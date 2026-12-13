//go:build linux

package main

import (
 "context"
 "crypto/sha256"
 "encoding/json"
 "errors"
 "flag"
 "fmt"
 "io"
 "log"
 "os"
 "path/filepath"
 "strings"
 "sync"
 "syscall"
 "time"
)

type Destination struct {
 name,key string
 send func(context.Context,Event)error
 queue *Spool
 legacy bool
}
func validChannel(n string)bool{
 switch n{case "slack","teams","webhook","email","snmp":return true};return false
}
func validLevel(n string)bool{
 switch n{case "WARNING","CRITICAL","RECOVERED","REMEDIATION":return true};return false
}
func validateRoutes(routes map[string][]string)error{
 for n,levels:=range routes{
  if !validChannel(n){return fmt.Errorf("unknown notification route %q",n)}
  seen:=map[string]bool{}
  for _,v:=range levels{if !validLevel(v)||seen[v]{return fmt.Errorf("invalid or duplicate level in route %q",n)};seen[v]=true}
 }
 return nil
}
func shouldRoute(routes map[string][]string,name,level string)bool{
 levels,ok:=routes[name];if !ok{return true}
 for _,v:=range levels{if v==level{return true}}
 return false
}
func destinations(c Config, observers ...func(string,string))([]*Destination,string,error){
 observe:=func(name,state string){if len(observers)>0&&observers[0]!=nil{observers[0](name,state)}}
 var ds []*Destination
 legacy,e:=notifier(c.WebhookFormat,c.PQMode);if e!=nil{return nil,"",e}
 mail,e:=newMailer(c.PQMode);if e!=nil{return nil,"",e}
 snmp,e:=newSNMP(c.PQMode);if e!=nil{return nil,"",e}
 add:=func(name string,n Notifier)error{
  if n.u==""{return nil}
  for _,d:=range ds{if d.name==name{return fmt.Errorf("duplicate %s configuration; use only one URL",name)}}
  n.client=pqHTTPClientObserved(c.PQMode,func(state string){observe(name,state)})
  ds=append(ds,&Destination{name:name,key:n.u,send:n.send});return nil
 }
 if legacy.u!=""{
  name:="webhook";if legacy.format=="slack"{name="slack"}
  if e=add(name,legacy);e!=nil{return nil,"",e}
  ds[len(ds)-1].legacy=true
 }
 for _,v:=range []struct{name,env string}{{"slack","NABIZ_SLACK_URL"},{"teams","NABIZ_TEAMS_URL"},{"webhook","NABIZ_JSON_URL"}}{
  raw:=os.Getenv(v.env);if raw==""{continue}
  if !configuredHTTPS(raw){return nil,"",fmt.Errorf("%s must be HTTPS",v.env)}
  format:=v.name;if format=="webhook"{format="json"}
  if e=add(v.name,Notifier{u:raw,format:format,client:pqHTTPClient(c.PQMode)});e!=nil{return nil,"",e}
 }
 if mail!=nil{mail.observe=func(state string){observe("email",state)};ds=append(ds,&Destination{name:"email",key:mail.destination(),send:mail.send,legacy:true})}
 if snmp!=nil{ds=append(ds,&Destination{name:"snmp",key:snmp.destination(),send:snmp.send,legacy:true})}
 return ds,endpointKey(legacy.u,mail,snmp),nil
}
func teamsPayload(e Event)any{
 // Text-only card; no actions or mentions, and no user-controlled links.
 text:=strings.NewReplacer("&","&amp;","<","&lt;",">","&gt;","[","\\[","]","\\]","(","\\(",")","\\)","*","\\*","_","\\_").Replace(e.message())
 return map[string]any{"type":"message","attachments":[]any{map[string]any{
  "contentType":"application/vnd.microsoft.card.adaptive","contentUrl":nil,
  "content":map[string]any{"$schema":"http://adaptivecards.io/schemas/adaptive-card.json","type":"AdaptiveCard","version":"1.2","body":[]any{
   map[string]any{"type":"TextBlock","text":text,"wrap":true},
  }},
 }}}
}
func slackPayload(e Event)any{
 text:=strings.NewReplacer("&","&amp;","<","&lt;",">","&gt;").Replace(e.message())
 return map[string]any{"text":text,"mrkdwn":false,"link_names":false,"unfurl_links":false,"unfurl_media":false}
}

type DeliveryStatus struct{
 LastAttempt time.Time `json:"last_attempt"`
 LastSuccess time.Time `json:"last_success"`
 LastError string `json:"last_error,omitempty"`
 Dropped uint64 `json:"dropped"`
}
type Fanout struct{
 destinations []*Destination
 root,control *Spool
 routes map[string][]string
}
func queueDir(dir,name string)string{if dir==""{return ""};return filepath.Join(dir,"notify-"+name)}
func openFanout(dir,legacy string,ds []*Destination,routes map[string][]string)(*Fanout,error){
 f:=&Fanout{destinations:ds,routes:routes}
 var err error
 f.root,err=openSpool(dir,legacy);if err!=nil{return nil,err}
 failed:=true;defer func(){if failed{f.close()}}()
 f.control,err=openSpool(queueDir(dir,"control"),"nabiz-control-v1");if err!=nil{return nil,err}
 for _,d:=range ds{
  d.queue,err=openSpool(queueDir(dir,d.name),d.key)
  if err!=nil{
   d.queue=nil
   // A changed destination or bad queue must not disable other destinations.
   log.Printf("notification channel %s disabled: %v",d.name,err)
  }
 }
 if f.root.path!=""{
  if _,e:=os.Stat(f.root.path);e==nil{
   // Preserve every old event, even if the previous shared queue had already
   // delivered it to one destination. Replay can duplicate, never silently discard.
   legacyCount:=0;for _,d:=range ds{if d.legacy{legacyCount++}}
   if len(f.root.data.Pending)>0 && legacyCount==0{return nil,errors.New("legacy pending alerts require their configured destinations for migration")}
   for _,d:=range ds{
    if !d.legacy{continue}
    if d.queue==nil{return nil,errors.New("legacy queue migration requires all destinations available")}
    if len(d.queue.data.Pending)+len(f.root.data.Pending)>maxPending{return nil,errors.New("legacy queue migration would overflow; archive and reconcile manually")}
   }
   for _,d:=range ds{
    if !d.legacy{continue}
    for _,ev:=range f.root.data.Pending{d.queue.enqueue(ev)}
    if e=d.queue.save();e!=nil{return nil,e}
   }
   if f.root.data.LastCleanup.After(f.control.data.LastCleanup){f.control.data.LastCleanup=f.root.data.LastCleanup}
   if e=f.control.save();e!=nil{return nil,e}
   archive:=f.root.path+".v03-"+fmt.Sprint(time.Now().UnixNano())
   if e=os.Rename(f.root.path,archive);e!=nil{return nil,e}
   log.Print("legacy notification state migrated and archived; duplicate deliveries possible")
  }else if !errors.Is(e,os.ErrNotExist){return nil,e}
 }
 failed=false;return f,nil
}
func(f *Fanout) close(){
 for _,d:=range f.destinations{if d.queue!=nil{d.queue.close()}}
 if f.control!=nil{f.control.close()}
 if f.root!=nil{f.root.close()}
}
func(f *Fanout) emit(ev Event){
 log.Print(ev.message())
 for _,d:=range f.destinations{
  if !shouldRoute(f.routes,d.name,ev.Level){continue}
  if d.queue==nil{log.Printf("%s notification not queued: channel state unavailable",d.name);continue}
  if d.queue.enqueue(ev){d.queue.data.Delivery.Dropped++;log.Printf("%s notification queue full; oldest event dropped",d.name)}
  if e:=d.queue.save();e!=nil{log.Printf("%s notification persistence failed: %v",d.name,e)}
 }
}
// Each destination has its own FIFO, independent attempt budget and backoff.
// No other destination waits for a failed endpoint before starting delivery.
func(f *Fanout) flush(ctx context.Context){
 var wg sync.WaitGroup
 for _,d:=range f.destinations{
  if d.queue==nil||len(d.queue.data.Pending)==0{continue}
  wg.Add(1);go func(d *Destination){defer wg.Done();d.flush(ctx)}(d)
 }
 wg.Wait()
}
func(d *Destination) flush(ctx context.Context){
 q:=d.queue
 if q.data.Delivery.LastError!=""&&time.Since(q.data.Delivery.LastAttempt)<30*time.Second{return}
 ctx,cancel:=context.WithTimeout(ctx,10*time.Second);defer cancel()
 for len(q.data.Pending)>0&&ctx.Err()==nil{
  q.data.Delivery.LastAttempt=time.Now().UTC()
  if err:=d.send(ctx,q.data.Pending[0]);err!=nil{
   // Do not persist or print a transport error that might contain secrets.
   q.data.Delivery.LastError="delivery failed"
   log.Printf("%s notification retry pending",d.name)
   if e:=q.save();e!=nil{log.Printf("%s delivery state persistence failed",d.name)}
   return
  }
  q.data.Delivery.LastSuccess=time.Now().UTC();q.data.Delivery.LastError=""
  q.ack()
  if e:=q.save();e!=nil{log.Printf("%s delivery state persistence failed",d.name);return}
 }
}

type ChannelStatus struct{
 Channel string `json:"channel"`
 Configured bool `json:"configured"`
 State string `json:"state"`
 Pending int `json:"pending"`
 DeliveryStatus
}
// Atomic queue snapshots are safe to read while watch holds its writer lock.
// Run under the agent UID; never expose paths, endpoint fingerprints or payloads.
func channelStatus(dir string,d *Destination)ChannelStatus{
 r:=ChannelStatus{Channel:d.name,Configured:true,State:"memory_only"}
 if dir==""{return r}
 r.State="unavailable"
 path:=filepath.Join(queueDir(dir,d.name),"state.json")
 fd,e:=syscall.Open(path,syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,0)
 if errors.Is(e,syscall.ENOENT){r.State="no_snapshot";return r};if e!=nil{return r}
 f:=os.NewFile(uintptr(fd),path);defer f.Close()
 info,e:=f.Stat();if e!=nil||!info.Mode().IsRegular()||info.Size()>8<<20{return r}
 var s spoolState
 if e=json.NewDecoder(io.LimitReader(f,8<<20)).Decode(&s);e!=nil{return r}
 if s.Endpoint!=fmt.Sprintf("%x",sha256.Sum256([]byte(d.key))){r.State="destination_changed";return r}
 r.State="snapshot";r.Pending=len(s.Pending);r.DeliveryStatus=s.Delivery
 return r
}
func runNotify(args []string)int{
 if len(args)<1||(args[0]!="test"&&args[0]!="status"){fmt.Fprintln(os.Stderr,"Usage: nabiz notify test|status --channel slack|teams|webhook|email|snmp|all --config path");return 1}
 fs:=flag.NewFlagSet("notify "+args[0],flag.ContinueOnError)
 path:=fs.String("config","","config path");channel:=fs.String("channel","all","notification channel");asJSON:=fs.Bool("json",false,"status JSON")
 if fs.Parse(args[1:])!=nil||fs.NArg()!=0||(*channel!="all"&&!validChannel(*channel)){return 1}
 c,e:=loadConfig(*path);if e!=nil{log.Print(e);return 1}
 ds,_,e:=destinations(c);if e!=nil{log.Print(e);return 1}
 if c.StateDir==""{c.StateDir=os.Getenv("STATE_DIRECTORY")}
 if len(ds)==0{fmt.Println("No notification destinations configured");return 1}
 if args[0]=="status"{
  out:=[]ChannelStatus{}
  for _,d:=range ds{if *channel=="all"||*channel==d.name{out=append(out,channelStatus(c.StateDir,d))}}
  if len(out)==0{return 1}
  if *asJSON{if json.NewEncoder(os.Stdout).Encode(out)!=nil{return 1}}else{
   for _,s:=range out{fmt.Printf("%s: %s pending=%d dropped=%d last_success=%s last_error=%s\n",s.Channel,s.State,s.Pending,s.Dropped,s.LastSuccess.Format(time.RFC3339),s.LastError)}
  }
  return 0
 }
 host,_:=os.Hostname()
 ev:=Event{Host:host,Level:"TEST",Metric:Metric{Name:"notification:test",Detail:"Operator-requested test; not an incident"},At:time.Now().UTC()}
 result:=0;count:=0
 for _,d:=range ds{
  if *channel!="all"&&*channel!=d.name{continue};count++
  ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second)
  e=d.send(ctx,ev);cancel()
  if e!=nil{fmt.Printf("%s: test failed\n",d.name);result=2}else{fmt.Printf("%s: test accepted by transport (not proof of human receipt)\n",d.name)}
 }
 if count==0{return 1};return result
}
