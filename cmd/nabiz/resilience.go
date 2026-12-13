//go:build linux

package main

import (
 "bufio"
 "crypto/sha256"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "math"
 "os"
 "path/filepath"
 "sort"
 "strconv"
 "strings"
 "syscall"
 "time"
)

// State contains only alert payloads and the cleanup cooldown, not webhook URLs.
// The endpoint fingerprint prevents replaying old alerts to a different destination.
const maxPending = 256
type spoolState struct {
 Endpoint string `json:"endpoint"`
 Pending []Event `json:"pending"`
 LastCleanup time.Time `json:"last_cleanup"`
 Delivery DeliveryStatus `json:"delivery"`
}
type Spool struct {
 path string
 lock *os.File
 data spoolState
}

func openSpool(dir, endpoint string) (*Spool, error) {
 s := &Spool{data: spoolState{Endpoint: fmt.Sprintf("%x",sha256.Sum256([]byte(endpoint)))}}
 if dir == "" { return s,nil }
 if !filepath.IsAbs(dir) || filepath.Clean(dir)!=dir { return nil,errors.New("state_dir must be an absolute clean path") }
 if err:=os.MkdirAll(dir,0700); err!=nil { return nil,err }
 // systemd DynamicUser may expose StateDirectory through a managed symlink.
 resolved,err:=filepath.EvalSymlinks(dir);if err!=nil{return nil,err};dir=resolved
 st,err:=os.Lstat(dir)
 if err!=nil { return nil,err }
 stat,ok:=st.Sys().(*syscall.Stat_t)
 if !st.IsDir() || st.Mode().Perm()&0077!=0 || !ok || stat.Uid!=uint32(os.Geteuid()) { return nil,errors.New("state directory must be private and owned by the agent") }
 fd,err:=syscall.Open(filepath.Join(dir,"lock"),syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC,0600)
 if err!=nil { return nil,err }
 s.lock=os.NewFile(uintptr(fd),"lock")
 if err=syscall.Flock(fd,syscall.LOCK_EX|syscall.LOCK_NB); err!=nil { s.close();return nil,errors.New("state directory already locked") }
 s.path=filepath.Join(dir,"state.json")
 fd,err=syscall.Open(s.path,syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK,0)
 if errors.Is(err,syscall.ENOENT) { return s,nil }
 if err!=nil { s.close();return nil,err }
 f:=os.NewFile(uintptr(fd),"state")
 defer f.Close()
 info,err:=f.Stat()
 if err!=nil || !info.Mode().IsRegular() || info.Size()>8<<20 { s.close();return nil,errors.New("invalid state file") }
 var loaded spoolState
 d:=json.NewDecoder(io.LimitReader(f,8<<20))
 err=d.Decode(&loaded)
 var extra any
 if err!=nil || d.Decode(&extra)!=io.EOF || len(loaded.Pending)>maxPending || loaded.Endpoint!=s.data.Endpoint { s.close();return nil,errors.New("invalid state or webhook destination changed; archive state.json before retrying") }
 s.data=loaded
 return s,nil
}
func(s *Spool) close(){if s.lock!=nil{s.lock.Close()}}
func(s *Spool) save() error {
 if s.path=="" {return nil}
 f,err:=os.CreateTemp(filepath.Dir(s.path),".state-")
 if err!=nil{return err}
 defer os.Remove(f.Name())
 if err=json.NewEncoder(f).Encode(s.data);err==nil {err=f.Sync()}
 if e:=f.Close();err==nil{err=e}
 if err!=nil{return err}
 if err=os.Rename(f.Name(),s.path);err!=nil{return err}
 d,err:=os.Open(filepath.Dir(s.path));if err!=nil{return err};defer d.Close()
 return d.Sync()
}
// Preserve transitions in order, coalesce duplicate reminders, explicitly report overflow.
func(s *Spool) enqueue(e Event)(dropped bool){
 n:=len(s.data.Pending)
 if n>0 {
  last:=s.data.Pending[n-1]
  if last.Level==e.Level && last.Metric.Name==e.Metric.Name && e.Level!="REMEDIATION" {
   s.data.Pending[n-1]=e;return false
  }
 }
 if n>=maxPending {copy(s.data.Pending,s.data.Pending[1:]);s.data.Pending=s.data.Pending[:n-1];dropped=true}
 s.data.Pending=append(s.data.Pending,e)
 return
}
func(s *Spool) ack(){if len(s.data.Pending)>0{s.data.Pending[0]=Event{};s.data.Pending=s.data.Pending[1:]}}

type point struct{at time.Time; value float64}
type Forecast struct{series map[string][]point}
type estimate struct{hours, r2 float64}

// Conservative least-squares trend: >= 5 samples spanning >= 10 minutes,
// positive growth of at least one percentage point, and R² >= 0.8.
func predict(p []point)(estimate,bool){
 if len(p)<5 || p[len(p)-1].at.Sub(p[0].at)<10*time.Minute || p[len(p)-1].value-p[0].value<1 {return estimate{},false}
 var x,y,xx,yy,xy float64
 for _,v:=range p {
  a:=v.at.Sub(p[0].at).Hours(); b:=v.value
  if math.IsNaN(b)||math.IsInf(b,0)||b<0||b>100{return estimate{},false}
  x+=a;y+=b;xx+=a*a;yy+=b*b;xy+=a*b
 }
 n:=float64(len(p));vx:=xx-x*x/n;vy:=yy-y*y/n;cov:=xy-x*y/n
 if vx<=0 || vy<=0 || cov<=0{return estimate{},false}
 slope:=cov/vx;r2:=cov*cov/(vx*vy)
 h:=(100-p[len(p)-1].value)/slope
 if r2<0.8 || h<0 || math.IsNaN(h)||math.IsInf(h,0){return estimate{},false}
 return estimate{h,math.Min(r2,1)},true
}

func(f *Forecast) observe(m Metric,now time.Time,horizon int,identity string) Metric {
 name:="forecast:"+m.Name
 key:=m.Name
 if f.series==nil{f.series=map[string][]point{}}
 // Mount or capacity changes invalidate the previous trend.
 key=key+"|"+identity
 for k:=range f.series{if strings.HasPrefix(k,m.Name+"|")&&k!=key{delete(f.series,k)}}
 if m.Percent==nil || m.Fault!="" || identity=="" {delete(f.series,key);return Metric{Name:name,Detail:"forecast unavailable"}}
 p:=f.series[key]
 if len(p)>0 && (!now.After(p[len(p)-1].at)||now.Sub(p[len(p)-1].at)>2*time.Hour||*m.Percent<p[len(p)-1].value-1){p=nil}
 p=append(p,point{now,*m.Percent})
 for len(p)>120 || (len(p)>1 && now.Sub(p[0].at)>2*time.Hour){p=p[1:]}
 f.series[key]=p
 e,ok:=predict(p)
 if !ok {return Metric{Name:name,Detail:"insufficient stable growth for prediction"}}
 detail:=fmt.Sprintf("linear estimate to exhaustion %.1f hours (R2 %.2f); not a guarantee",e.hours,e.r2)
 if e.hours<=float64(horizon){return Metric{Name:name,Advisory:detail}}
 return Metric{Name:name,Detail:"up",AdvisoryDetail:detail}
}
func diskIdentity(path string)string{
 var st syscall.Stat_t
 var fs syscall.Statfs_t
 if syscall.Stat(path,&st)!=nil || syscall.Statfs(path,&fs)!=nil{return ""}
 return fmt.Sprintf("%d:%v:%d:%d",st.Dev,fs.Fsid,fs.Blocks,fs.Files)
}

// Exact mount-point check, not merely an existing directory.
func mountPresent(path string) (bool,error){
 f,e:=os.Open("/proc/self/mountinfo");if e!=nil{return false,e};defer f.Close()
 return parseMount(f,path)
}
func parseMount(r io.Reader,path string)(bool,error){
 sc:=bufio.NewScanner(r);sc.Buffer(make([]byte,4096),1<<20)
 esc:=strings.NewReplacer(`\040`," ",`\011`,"\t",`\012`,"\n",`\134`,`\`)
 for sc.Scan(){f:=strings.Fields(sc.Text());if len(f)>5&&esc.Replace(f[4])==path{return true,nil}}
 return false,sc.Err()
}

// PSI metrics measure time stalled, not utilization. Report explicit
// advisories at >=10% some stall and >=5% full stall over the last 10 seconds.
func pressureMetrics()[]Metric{
 out:=[]Metric{}
 for _,resource:=range []string{"cpu","memory","io"}{
  b,e:=os.ReadFile("/proc/pressure/"+resource)
  if e!=nil{out=append(out,Metric{Name:"psi:"+resource,Detail:"pressure unavailable"});continue}
  out=append(out,parsePressure(resource,string(b))...)
 }
 return out
}
func parsePressure(resource,body string)[]Metric{
 out:=[]Metric{}
 for _,line:=range strings.Split(body,"\n"){
  f:=strings.Fields(line);if len(f)<2 || (f[0]!="some"&&f[0]!="full"){continue}
  name:="psi:"+resource+":"+f[0]
  for _,field:=range f[1:]{
   if !strings.HasPrefix(field,"avg10="){continue}
   v,e:=strconv.ParseFloat(strings.TrimPrefix(field,"avg10="),64)
   if e!=nil||math.IsNaN(v)||math.IsInf(v,0)||v<0||v>100{out=append(out,fault(name,errors.New("invalid PSI")));break}
   detail:=fmt.Sprintf("%.2f%% stalled over 10 seconds",v);limit:=10.0;if f[0]=="full"{limit=5}
   if v>=limit{out=append(out,Metric{Name:name,Advisory:detail})}else{out=append(out,Metric{Name:name,Detail:"up",AdvisoryDetail:detail})}
   break
  }
 }
 return out
}

type linkCounters map[string]uint64
func readLinkCounters(iface string)(linkCounters,error){
 c:=linkCounters{}
 for _,k:=range []string{"rx_errors","tx_errors","rx_dropped","tx_dropped"}{
  b,e:=os.ReadFile(filepath.Join("/sys/class/net",iface,"statistics",k));if e!=nil{return nil,e}
  v,e:=strconv.ParseUint(strings.TrimSpace(string(b)),10,64);if e!=nil{return nil,e};c[k]=v
 }
 return c,nil
}
func linkIssues(iface string,a,b linkCounters)[]Metric{
 out:=[]Metric{}
 for _,k:=range []string{"rx_errors","tx_errors","rx_dropped","tx_dropped"}{
  name:="net:"+iface+":"+k
  av,ok:=a[k];bv,bok:=b[k]
  if !ok||!bok||bv<av{out=append(out,Metric{Name:name,Detail:"warming up or counter reset"});continue}
  d:=bv-av
  if d>0{out=append(out,Metric{Name:name,Advisory:fmt.Sprintf("%d new %s since previous sample",d,k)})}else{out=append(out,Metric{Name:name,Detail:"up"})}
 }
 return out
}

// Local-only diagnosis: process RSS, not CPU or proof of causation.
// No command lines, environment variables or process details in webhook alerts.
type Process struct{PID int `json:"pid"`; Name string `json:"name"`; RSSKiB uint64 `json:"rss_kib"`}
func topMemory()[]Process{
 entries,e:=os.ReadDir("/proc");if e!=nil{return nil}
 out:=[]Process{}
 for _,entry:=range entries{
  pid,e:=strconv.Atoi(entry.Name());if e!=nil||pid<=0{continue}
  b,e:=os.ReadFile(filepath.Join("/proc",entry.Name(),"status"));if e!=nil{continue}
  p:=Process{PID:pid}
  for _,l:=range strings.Split(string(b),"\n"){
   if strings.HasPrefix(l,"Name:"){p.Name=strings.Map(func(r rune)rune{if r<32||r==127{return -1};return r},strings.TrimSpace(strings.TrimPrefix(l,"Name:")))}
   if strings.HasPrefix(l,"VmRSS:"){f:=strings.Fields(l);if len(f)>=2{p.RSSKiB,_=strconv.ParseUint(f[1],10,64)}}
  }
  if p.RSSKiB>0{out=append(out,p)}
 }
 sort.Slice(out,func(i,j int)bool{if out[i].RSSKiB==out[j].RSSKiB{return out[i].PID<out[j].PID};return out[i].RSSKiB>out[j].RSSKiB})
 if len(out)>5{out=out[:5]};return out
}
