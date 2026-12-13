//go:build linux

package main

import (
 "context"
 "crypto/tls"
 "encoding/json"
 "encoding/hex"
 "errors"
 "fmt"
 "io"
 "log"
 "net"
 "net/http"
 "net/mail"
 "net/smtp"
 "net/url"
 "os"
 "os/exec"
 "path/filepath"
 "strconv"
 "strings"
 "syscall"
 "time"
 "unicode/utf8"
)

// Separate root timer; the unprivileged watchdog cannot request arbitrary actions.
type RemediationPolicy struct {
 Enabled bool `json:"enabled"`
 DryRun bool `json:"dry_run"`
 Critical float64 `json:"critical_percent"`
}
func readRemediationPolicy(path string)(RemediationPolicy,error){
 p:=RemediationPolicy{DryRun:true,Critical:95}
 parent,e:=os.Lstat(filepath.Dir(path));if e!=nil{return p,e}
 owner,ok:=parent.Sys().(*syscall.Stat_t)
 if !ok||owner.Uid!=0||!parent.IsDir()||parent.Mode().Perm()&0022!=0{return p,errors.New("remediation policy parent must be root-owned and not group/world writable")}
 fd,e:=syscall.Open(path,syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,0)
 if e!=nil{return p,e}
 f:=os.NewFile(uintptr(fd),path);defer f.Close()
 st,e:=f.Stat();if e!=nil{return p,e}
 stat,ok:=st.Sys().(*syscall.Stat_t)
 if !ok||stat.Uid!=0||!st.Mode().IsRegular()||st.Mode().Perm()&0022!=0||st.Size()>4096{return p,errors.New("remediation policy must be a root-owned non-writable regular file")}
 d:=json.NewDecoder(io.LimitReader(f,4096));d.DisallowUnknownFields()
 if e=d.Decode(&p);e!=nil{return p,e};var extra any
 if d.Decode(&extra)!=io.EOF||!(p.Critical>=90&&p.Critical<=100){return p,errors.New("invalid remediation policy (critical must be 90..100)")}
 return p,nil
}
type RemediationResult struct {
 At time.Time `json:"at"`
 Code int `json:"code"`
 Detail string `json:"detail"`
 Attempted bool `json:"attempted"`
}
const resultDir="/run/nabiz-remediation"
func publishRemediationResult(r RemediationResult)error{
 st,e:=os.Lstat(resultDir);if e!=nil{return e}
 owner,ok:=st.Sys().(*syscall.Stat_t)
 if !ok||owner.Uid!=0||!st.IsDir()||st.Mode().Perm()&0022!=0{return errors.New("unsafe remediation report directory")}
 f,e:=os.CreateTemp(resultDir,".result-");if e!=nil{return e};defer os.Remove(f.Name())
 if e=json.NewEncoder(f).Encode(r);e==nil{e=f.Chmod(0644)}
 if ce:=f.Close();e==nil{e=ce};if e!=nil{return e}
 return os.Rename(f.Name(),filepath.Join(resultDir,"result.json"))
}
func readRemediationResult()(RemediationResult,bool){
 var r RemediationResult
 path:=filepath.Join(resultDir,"result.json")
 fd,e:=syscall.Open(path,syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,0);if e!=nil{return r,false}
 f:=os.NewFile(uintptr(fd),path);defer f.Close()
 st,e:=f.Stat();if e!=nil{return r,false}
 owner,ok:=st.Sys().(*syscall.Stat_t)
 if !ok||owner.Uid!=0||!st.Mode().IsRegular()||st.Mode().Perm()&0022!=0||st.Size()>4096{return r,false}
 e=json.NewDecoder(io.LimitReader(f,4096)).Decode(&r)
 return r,e==nil&&!r.At.IsZero()
}
func runRemediation(ctx context.Context)(code int){
 if os.Geteuid()!=0{log.Print("remediation requires root");return 1}
 result:=RemediationResult{Detail:"no action required"}
 defer func(){result.Code=code;result.At=time.Now().UTC();if code!=0&&result.Detail=="no action required"{result.Detail="remediation unavailable or unresolved; inspect root timer journal"};if e:=publishRemediationResult(result);e!=nil{log.Printf("remediation report unavailable: %v",e)}}()
 p,e:=readRemediationPolicy("/etc/nabiz/remediation.json");if e!=nil{log.Print(e);return 1}
 if !p.Enabled{log.Print("remediation disabled");return 0}
 const journal="/var/log/journal"
 resolved,e:=filepath.EvalSymlinks(journal)
 if e!=nil||resolved!=journal{log.Print("persistent journal missing or symlinked; no action");return 2}
 m:=diskRead(journal)[0]
 if m.Percent==nil{log.Print("journal filesystem measurement unavailable");return 2}
 if *m.Percent<p.Critical{return 0}
 if p.DryRun{result.Attempted=true;result.Detail=fmt.Sprintf("dry run: journal filesystem %.1f%%; no files changed",*m.Percent);log.Print(result.Detail);return 0}
 s,e:=openSpool("/var/lib/nabiz-remediation","");if e!=nil{log.Print(e);return 1};defer s.close()
 if time.Since(s.data.LastCleanup)<time.Hour{return 0}
 s.data.LastCleanup=time.Now();if e=s.save();e!=nil{log.Print("cannot persist cooldown; refusing cleanup");return 1}
 // Recheck the fixed target, not a path supplied by the agent.
 before:=diskRead(journal)[0]
 if before.Percent==nil||*before.Percent<p.Critical||diskIdentity(journal)==""{log.Print("critical condition no longer confirmed");return 2}
 identity:=diskIdentity(journal)
 c,cancel:=context.WithTimeout(ctx,15*time.Second);defer cancel()
 cmd:=exec.CommandContext(c,"/usr/bin/journalctl","--directory=/var/log/journal","--vacuum-time=14d")
 cmd.Stdout=os.Stdout;cmd.Stderr=os.Stderr
 result.Attempted=true
 e=cmd.Run()
 after:=diskRead(journal)[0]
 if e!=nil||after.Percent==nil||identity!=diskIdentity(journal){log.Printf("cleanup unsuccessful or verification unavailable: %v",e);return 2}
 result.Detail=fmt.Sprintf("archived journal cleanup: %.1f%% -> %.1f%%",*before.Percent,*after.Percent)
 log.Print(result.Detail)
 if *after.Percent>=p.Critical{return 2};return 0
}

func configuredHTTPS(raw string)bool{
 u,e:=url.Parse(raw);return e==nil&&u.Scheme=="https"&&u.Hostname()!=""&&u.User==nil&&u.Fragment==""
}
type Heartbeat struct{ url string; client *http.Client; interval time.Duration; last time.Time; failed bool }
func newHeartbeat(mode string,seconds int)(*Heartbeat,error){
 raw:=os.Getenv("NABIZ_HEARTBEAT_URL");if raw==""{return nil,nil}
 if !configuredHTTPS(raw){return nil,errors.New("NABIZ_HEARTBEAT_URL must be HTTPS")}
 return &Heartbeat{url:raw,client:pqHTTPClient(mode),interval:time.Duration(seconds)*time.Second},nil
}
// A heartbeat is an independent GET, never contains host metrics, and is only
// attempted after a sampling cycle. The external receiver must detect silence.
func(h *Heartbeat) tick(ctx context.Context){
 if h==nil||time.Since(h.last)<h.interval{return}
 h.last=time.Now()
 req,e:=http.NewRequestWithContext(ctx,"GET",h.url,nil)
 if e==nil{
  var r *http.Response;r,e=h.client.Do(req)
  if e==nil{r.Body.Close();if r.StatusCode<200||r.StatusCode>=300{e=errors.New("non-2xx heartbeat response")}}
 }
 if e!=nil{if !h.failed{log.Print("heartbeat delivery failed (URL omitted)")};h.failed=true
 }else{if h.failed{log.Print("heartbeat delivery recovered")};h.failed=false}
}

type Mailer struct{addr,host,from,to,user,password,mode string; lastPQ string; observe func(string)}
func newMailer(mode string)(*Mailer,error){
 addr:=os.Getenv("NABIZ_SMTP_ADDR")
 if addr==""{return nil,nil}
 host,port,e:=net.SplitHostPort(addr)
 if e!=nil||host==""||port==""{return nil,errors.New("SMTP address must be host:port for implicit TLS")}
 m:=&Mailer{addr:addr,host:host,from:os.Getenv("NABIZ_SMTP_FROM"),to:os.Getenv("NABIZ_SMTP_TO"),user:os.Getenv("NABIZ_SMTP_USER"),password:os.Getenv("NABIZ_SMTP_PASSWORD"),mode:mode}
 for _,a:=range []string{m.from,m.to}{v,e:=mail.ParseAddress(a);if e!=nil||v.Address!=a||strings.ContainsAny(a,"\r\n"){return nil,errors.New("SMTP sender and recipient must be bare email addresses")}}
 if (m.user=="")!=(m.password==""){return nil,errors.New("SMTP username and password must both be set")}
 return m,nil
}
func(m *Mailer) destination()string{if m==nil{return ""};return m.addr+"|"+m.from+"|"+m.to+"|"+m.user}
func(m *Mailer) send(ctx context.Context,ev Event)error{
 if m==nil{return nil}
 ctx,cancel:=context.WithTimeout(ctx,10*time.Second);defer cancel()
 cfg:=pqTLSConfig(m.mode,func(s tls.ConnectionState){
  if m.mode!="preferred"{return}
  status:="classical";if isHybrid(s.CurveID){status="hybrid"}else if s.CurveID==0{status="unknown"}
  if status==m.lastPQ{return}
  if status!="hybrid"{log.Print("SMTP PQ fallback: classical or unknown key exchange")}
  if m.observe!=nil&&(status!="hybrid"||m.lastPQ!=""){m.observe(status)}
  m.lastPQ=status
 })
 cfg.ServerName=m.host
 d:=tls.Dialer{NetDialer:&net.Dialer{Timeout:5*time.Second},Config:cfg}
 conn,e:=d.DialContext(ctx,"tcp",m.addr);if e!=nil{return errors.New("SMTP verified TLS connection failed")}
 defer conn.Close()
 deadline,_:=ctx.Deadline();conn.SetDeadline(deadline)
 c,e:=smtp.NewClient(conn,m.host);if e!=nil{return errors.New("SMTP greeting failed")};defer c.Close()
 if m.user!=""{
  if e=c.Auth(smtp.PlainAuth("",m.user,m.password,m.host));e!=nil{return errors.New("SMTP authentication failed")}
 }
 if c.Mail(m.from)!=nil||c.Rcpt(m.to)!=nil{return errors.New("SMTP envelope rejected")}
 w,e:=c.Data();if e!=nil{return errors.New("SMTP DATA rejected")}
 // Fixed headers and untrusted event text confined to body.
 msg:="From: "+m.from+"\r\nTo: "+m.to+"\r\nSubject: NABIZ infrastructure alert\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n"+ev.message()+"\r\n"
 if _,e=io.WriteString(w,msg);e!=nil{return errors.New("SMTP write failed")}
 if e=w.Close();e!=nil{return errors.New("SMTP message rejected")}
 _=c.Quit()
 return nil
}

func validateExtensions(c Config)error{
 if c.HeartbeatSeconds<30||c.HeartbeatSeconds>86400{return errors.New("heartbeat_seconds must be 30..86400")}
 if c.HardwareSeconds<60||c.HardwareSeconds>86400{return errors.New("hardware_seconds must be 60..86400")}
 if len(c.SmartDevices)>8||len(c.GrowthDirs)>8{return errors.New("at most 8 SMART devices and 8 growth directories")}
 for _,p:=range c.SmartDevices{
  if filepath.Dir(p)!="/dev"||filepath.Clean(p)!=p||strings.HasPrefix(filepath.Base(p),"-"){return errors.New("SMART devices must be explicit /dev block devices")}
 }
 for _,p:=range c.GrowthDirs{if !filepath.IsAbs(p)||filepath.Clean(p)!=p||p=="/"{return errors.New("growth directories must be explicit absolute non-root paths")}}
 if c.GrowthMiBHour<1||c.GrowthMiBHour>1048576{return errors.New("growth_mib_hour must be 1..1048576")}
 if c.PrometheusFile!=""&&(!filepath.IsAbs(c.PrometheusFile)||filepath.Clean(c.PrometheusFile)!=c.PrometheusFile||!strings.HasSuffix(c.PrometheusFile,".prom")){return errors.New("prometheus_file must be an absolute .prom path")}
 return nil
}

type SNMP struct{ target,user,trapOID,messageOID,confDir,baseOID,mode,engine string }
func numericOID(s string)bool{
 if len(s)<3||len(s)>200||!strings.HasPrefix(s,"."){return false}
 parts:=strings.Split(s[1:],".");if len(parts)<2||len(parts)>64{return false}
 for _,part:=range parts{if part==""{return false};for _,r:=range part{if r<'0'||r>'9'{return false}};if _,e:=strconv.ParseUint(part,10,32);e!=nil{return false}}
 return true
}
func newSNMP(mode string)(*SNMP,error){
 raw:=os.Getenv("NABIZ_SNMP_TARGET");if raw==""{return nil,nil}
 if mode=="strict"||os.Getenv("NABIZ_SNMP_ALLOW_CLASSICAL")!="1"{return nil,errors.New("SNMPv3 is classical-only; strict mode refuses it and other modes require explicit opt-in")}
 host,port,e:=net.SplitHostPort(raw);n,pe:=strconv.Atoi(port)
 if e!=nil||pe!=nil||n<1||n>65535||host==""||strings.HasPrefix(host,"-"){return nil,errors.New("invalid SNMP target host:port")}
 target:="udp:"+net.JoinHostPort(host,port)
 if ip:=net.ParseIP(host);ip!=nil&&ip.To4()==nil{target="udp6:"+net.JoinHostPort(host,port)}else{for _,r:=range host{if !((r>='a'&&r<='z')||(r>='A'&&r<='Z')||(r>='0'&&r<='9')||r=='.'||r=='-'){return nil,errors.New("invalid SNMP host")}}}
 s:=&SNMP{target:target,user:os.Getenv("NABIZ_SNMP_USER"),trapOID:os.Getenv("NABIZ_SNMP_TRAP_OID"),messageOID:os.Getenv("NABIZ_SNMP_MESSAGE_OID"),confDir:os.Getenv("NABIZ_SNMP_CONFIG_DIR")}
 s.baseOID=os.Getenv("NABIZ_SNMP_BASE_OID")
 s.mode=os.Getenv("NABIZ_SNMP_MODE");if s.mode==""{s.mode="inform"}
 s.engine=os.Getenv("NABIZ_SNMP_ENGINE_ID")
 if s.user==""||len(s.user)>32||strings.ContainsAny(s.user,"\r\n\x00")||!filepath.IsAbs(s.confDir)||filepath.Clean(s.confDir)!=s.confDir{return nil,errors.New("SNMP requires username and private configuration directory")}
 if s.baseOID!="" {
  if !validEnterpriseBase(s.baseOID)||s.trapOID!=""||s.messageOID!=""{return nil,errors.New("set assigned SNMP base OID or legacy trap/message OIDs, not both")}
 }else if !numericOID(s.trapOID)||!numericOID(s.messageOID){return nil,errors.New("SNMP requires assigned base or legacy numeric OIDs")}
 if s.mode!="inform"&&s.mode!="trap"{return nil,errors.New("SNMP mode must be inform or trap")}
 if s.mode=="trap"{
  b,e:=hex.DecodeString(strings.TrimPrefix(s.engine,"0x"));if e!=nil||len(b)<5||len(b)>32||!strings.HasPrefix(s.engine,"0x"){return nil,errors.New("SNMPv3 trap requires a stable 5..32 byte hexadecimal engine ID with 0x prefix")}
 }else if s.engine!=""{return nil,errors.New("engine ID applies only to trap mode")}
 // Credentials must be in a protected Net-SNMP configuration file, never CLI arguments.
 st,e:=os.Stat(filepath.Join(s.confDir,"snmp.conf"));if e!=nil||!st.Mode().IsRegular()||st.Mode().Perm()&0077!=0{return nil,errors.New("SNMP snmp.conf must be readable and private (0600 or 0400)")}
 return s,nil
}
func validEnterpriseBase(s string)bool{
 if !numericOID(s)||!strings.HasPrefix(s,".1.3.6.1.4.1."){return false}
 p:=strings.Split(strings.TrimPrefix(s,".1.3.6.1.4.1."),".")
 if len(p)!=2{return false}
 for _,v:=range p{n,e:=strconv.ParseUint(v,10,32);if e!=nil||n==0||strconv.FormatUint(n,10)!=v{return false}}
 return true
}
func eventCode(ev Event)int{
 if ev.Level=="TEST"{return 9}
 if ev.Metric.Kind=="pq_downgrade"{return 10}
 if ev.Level=="REMEDIATION"{
  if ev.Metric.Kind=="remediation_failed"{return 7}
  if ev.Metric.Kind=="remediation_succeeded"{return 6}
  return 8
 }
 if ev.Level=="RECOVERED"{return 3}
 if strings.HasPrefix(ev.Metric.Name,"forecast:")&&ev.Level=="WARNING"{return 4}
 if ev.Level=="CRITICAL"{
  for _,prefix:=range []string{"smart:","gpu:","thermal:","ecc:"}{if strings.HasPrefix(ev.Metric.Name,prefix){return 5}}
  return 2
 }
 return 1
}
func(s *SNMP) destination()string{
 if s==nil{return ""}
 if s.baseOID==""&&s.mode=="inform"{return s.target+"|"+s.user+"|"+s.trapOID+"|"+s.messageOID}
 return fmt.Sprintf("%q|%q|%q|%q|%q|%q|%q",s.target,s.user,s.trapOID,s.messageOID,s.baseOID,s.mode,s.engine)
}
func snmpText(v string,limit int)string{
 v=strings.Map(func(r rune)rune{if r<32||r==127{return ' '};return r},v)
 for len(v)>limit{v=v[:len(v)-1];for !utf8.ValidString(v){v=v[:len(v)-1]}}
 return v
}
func(s *SNMP) args(ev Event)[]string{
 args:=[]string{"-v","3","-l","authPriv","-u",s.user,"-a","SHA-256","-x","AES","-r","0","-t","2"}
 if s.mode=="trap"{args=append(args,"-e",s.engine)}
 args=append(args,s.target,"")
 if s.baseOID==""{return append(args,s.trapOID,s.messageOID,"s",snmpText(ev.message(),1000))}
 b:=s.baseOID
 return append(args,b+".0."+strconv.Itoa(eventCode(ev)),
 b+".1.1.0","s",snmpText(ev.Host,255),
 b+".1.2.0","s",snmpText(ev.Metric.Name,255),
 b+".1.3.0","s",snmpText(ev.Level,32),
 b+".1.4.0","s",snmpText(ev.message(),1000),
 b+".1.5.0","s",ev.At.UTC().Format(time.RFC3339))
}
func(s *SNMP) send(ctx context.Context,ev Event)error{
 if s==nil{return nil}
 c,cancel:=context.WithTimeout(ctx,5*time.Second);defer cancel()
 binary:="/usr/bin/snmpinform";if s.mode=="trap"{binary="/usr/bin/snmptrap"}
 cmd:=exec.CommandContext(c,binary,s.args(ev)...)
 cmd.Env=[]string{"PATH=/usr/bin:/bin","LC_ALL=C","SNMPCONFPATH="+s.confDir,"HOME="+s.confDir}
 if e:=cmd.Run();e!=nil{return errors.New("SNMPv3 notification failed (target omitted)")}
 return nil
}
func endpointKey(web string,m *Mailer,s *SNMP)string{
 if m==nil&&s==nil{return web}
 return fmt.Sprintf("%q|%q|%q",web,m.destination(),s.destination())
}
