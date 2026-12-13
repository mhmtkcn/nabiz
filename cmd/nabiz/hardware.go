//go:build linux

package main

import (
 "bytes"
 "context"
 "encoding/csv"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "math"
 "os"
 "os/exec"
 "path/filepath"
 "strconv"
 "strings"
 "syscall"
 "time"
)

type limitedBuffer struct{ bytes.Buffer }
func(b *limitedBuffer) Write(p []byte)(int,error){
 if len(p)>1<<20-b.Len(){return 0,errors.New("probe output exceeds 1 MiB")}
 return b.Buffer.Write(p)
}
func probeCommand(ctx context.Context,paths []string,args ...string)([]byte,error){
 var path string
 for _,p:=range paths{if st,e:=os.Stat(p);e==nil&&st.Mode().IsRegular(){path=p;break}}
 if path==""{return nil,errors.New("optional hardware utility unavailable")}
 c,cancel:=context.WithTimeout(ctx,5*time.Second);defer cancel()
 cmd:=exec.CommandContext(c,path,args...);cmd.Env=[]string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL=C"}
 var out limitedBuffer;cmd.Stdout=&out;cmd.Stderr=io.Discard
 e:=cmd.Run()
 if c.Err()!=nil{return nil,c.Err()}
 return out.Bytes(),e
}
func valueMetric(name,unit string,v float64,warning,critical float64) Metric{
 m:=Metric{Name:name,Detail:"up",Value:&v,Unit:unit}
 detail:=fmt.Sprintf("%.2f %s",v,unit)
 m.AdvisoryDetail=detail
 if v>=critical{m.Fault=detail+" exceeds critical limit"}else if v>=warning{m.Advisory=detail+" exceeds warning limit"}
 return m
}
func unknownMetric(n string)Metric{return Metric{Name:n,Detail:"measurement unavailable"}}
func smartMetrics(ctx context.Context,dev string)[]Metric{
 name:="smart:"+dev
 st,e:=os.Stat(dev);if e!=nil||st.Mode()&os.ModeDevice==0||st.Mode()&os.ModeCharDevice!=0{return []Metric{unknownMetric(name)}}
 b,err:=probeCommand(ctx,[]string{"/usr/sbin/smartctl","/usr/bin/smartctl"},"-a","-j",dev)
 m:=parseSMART(name,b)
 // smartctl's nonzero bitmask may describe a failing disk, not a failed probe.
 if err!=nil{
  var exit *exec.ExitError
  if !errors.As(err,&exit)||exit.ExitCode()&7!=0{return append([]Metric{unknownMetric(name+":collection")},m...)}
 }
 return m
}
func parseSMART(name string,b []byte)[]Metric{
 var v struct{
  Health *struct{Passed *bool `json:"passed"`} `json:"smart_status"`
  Temp *struct{Current *float64 `json:"current"`} `json:"temperature"`
  NVMe *struct{
   Critical *uint64 `json:"critical_warning"`
   Used *float64 `json:"percentage_used"`
   Media *uint64 `json:"media_errors"`
   Spare *float64 `json:"available_spare"`
   SpareThreshold *float64 `json:"available_spare_threshold"`
  } `json:"nvme_smart_health_information_log"`
 }
 if json.Unmarshal(b,&v)!=nil{return []Metric{unknownMetric(name)}}
 out:=[]Metric{}
 if v.Health==nil||v.Health.Passed==nil{out=append(out,unknownMetric(name))}else if !*v.Health.Passed{out=append(out,fault(name,errors.New("SMART health assessment failed")))}else{out=append(out,Metric{Name:name,Detail:"up"})}
 if v.Temp!=nil&&v.Temp.Current!=nil{out=append(out,valueMetric(name+":temperature","celsius",*v.Temp.Current,60,70))}
 if v.NVMe!=nil{
  n:=v.NVMe
  if n.Critical!=nil{m:=Metric{Name:name+":nvme_critical",Detail:"up"};if *n.Critical!=0{m.Fault=fmt.Sprintf("NVMe critical warning bitmask 0x%x",*n.Critical)};out=append(out,m)}
  if n.Used!=nil{out=append(out,valueMetric(name+":wear","percent",*n.Used,80,100))}
  if n.Media!=nil{q:=float64(*n.Media);out=append(out,Metric{Name:name+":media_errors",Detail:"lifetime counter (not proof of current failure)",Value:&q,Unit:"count"})}
  if n.Spare!=nil&&n.SpareThreshold!=nil{q:=*n.Spare;m:=Metric{Name:name+":spare",Detail:"up",Value:&q,Unit:"percent"};if q<=*n.SpareThreshold{m.Fault="NVMe available spare at or below device threshold"};out=append(out,m)}
 }
 return out
}
func parseGPU(b []byte)[]Metric{
 r:=csv.NewReader(bytes.NewReader(b));r.TrimLeadingSpace=true
 out:=[]Metric{}
 for i:=0;i<64;i++{
  f,e:=r.Read();if e==io.EOF{break};if e!=nil||len(f)!=6{return []Metric{unknownMetric("gpu")}}
  idx,e:=strconv.Atoi(strings.TrimSpace(f[0]));if e!=nil||idx<0{return []Metric{unknownMetric("gpu")}}
  name:=fmt.Sprintf("gpu:%d",idx)
  num:=func(i int)(float64,bool){v,e:=strconv.ParseFloat(strings.TrimSpace(f[i]),64);return v,e==nil&&!math.IsNaN(v)&&!math.IsInf(v,0)&&v>=0}
  if v,ok:=num(1);ok{out=append(out,valueMetric(name+":temperature","celsius",v,85,95))}else{out=append(out,unknownMetric(name+":temperature"))}
  if v,ok:=num(2);ok{out=append(out,pct(name+":utilization",v))}else{out=append(out,unknownMetric(name+":utilization"))}
  used,uok:=num(3);total,tok:=num(4)
  if uok&&tok&&total>0&&used<=total{out=append(out,pct(name+":vram",100*used/total))}else{out=append(out,unknownMetric(name+":vram"))}
  if v,ok:=num(5);ok{m:=Metric{Name:name+":ecc_uncorrected",Detail:"up",Value:&v,Unit:"count"};if v>0{m.Advisory="nonzero volatile uncorrectable ECC counter; inspect GPU"};out=append(out,m)}else{out=append(out,unknownMetric(name+":ecc_uncorrected"))}
 }
 if len(out)==0{return []Metric{unknownMetric("gpu")}};return out
}
func gpuMetrics(ctx context.Context)[]Metric{
 b,e:=probeCommand(ctx,[]string{"/usr/bin/nvidia-smi"},"--query-gpu=index,temperature.gpu,utilization.gpu,memory.used,memory.total,ecc.errors.uncorrected.volatile.total","--format=csv,noheader,nounits")
 if e!=nil{return []Metric{unknownMetric("gpu")}};return parseGPU(b)
}
func sysNumber(p string)(float64,bool){
 b,e:=os.ReadFile(p);if e!=nil{return 0,false};v,e:=strconv.ParseFloat(strings.TrimSpace(string(b)),64)
 return v,e==nil&&!math.IsNaN(v)&&!math.IsInf(v,0)
}
func thermalMetrics()[]Metric{
 paths,_:=filepath.Glob("/sys/class/thermal/thermal_zone*/temp")
 out:=[]Metric{}
 for i,p:=range paths{if i>=64{break};name:="thermal:"+filepath.Base(filepath.Dir(p));v,ok:=sysNumber(p)
  if !ok{out=append(out,unknownMetric(name));continue}
  out=append(out,valueMetric(name,"celsius",v/1000,85,95))
 }
 if len(out)==0{out=append(out,unknownMetric("thermal"))};return out
}
func eccMetrics()[]Metric{
 out:=[]Metric{}
 for _,kind:=range []string{"ce_count","ue_count"}{
  paths,_:=filepath.Glob("/sys/devices/system/edac/mc/mc*/"+kind)
  for i,p:=range paths{if i>=64{break};name:="ecc:"+filepath.Base(filepath.Dir(p))+":"+kind;v,ok:=sysNumber(p);if !ok||v<0{out=append(out,unknownMetric(name));continue}
   m:=Metric{Name:name,Detail:"up",Value:&v,Unit:"count"}
   if kind=="ue_count"&&v>0{m.Advisory="nonzero cumulative uncorrected ECC counter; investigate"}
   if kind=="ce_count"&&v>0{m.Advisory="nonzero cumulative corrected ECC counter; investigate trend"}
   out=append(out,m)
  }
 }
 if len(out)==0{out=append(out,unknownMetric("ecc"))};return out
}

type dirSnapshot struct{bytes uint64; identity uint64; inode uint64; at time.Time}
const maxScanEntries=10000
// Bounded, same-device, no intentional symlink traversal. Partial scans are
// never used for growth estimates. Allocated blocks count each hardlink once.
func scanDirectory(ctx context.Context,root string)(dirSnapshot,error){
 resolved,e:=filepath.EvalSymlinks(root);if e!=nil||resolved!=root{return dirSnapshot{},errors.New("directory missing or symlinked")}
 st,e:=os.Lstat(root);if e!=nil||!st.IsDir(){return dirSnapshot{},errors.New("directory unavailable")}
 rs,ok:=st.Sys().(*syscall.Stat_t);if !ok{return dirSnapshot{},errors.New("directory identity unavailable")}
 c,cancel:=context.WithTimeout(ctx,2*time.Second);defer cancel()
 snap:=dirSnapshot{identity:uint64(rs.Dev),inode:rs.Ino,at:time.Now()}
 seen:=map[uint64]bool{}
 count:=0
 var walk func(string,int)error
 walk=func(path string,depth int)error{
  if depth>64{return errors.New("directory depth limit reached")}
  fd,e:=syscall.Open(path,syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC,0);if e!=nil{return e}
  f:=os.NewFile(uintptr(fd),path);defer f.Close()
  info,e:=f.Stat();if e!=nil{return e};s,ok:=info.Sys().(*syscall.Stat_t);if !ok||s.Dev!=rs.Dev{return nil}
  for {
   entries,e:=f.ReadDir(128)
   for _,entry:=range entries{
    count++;if count>maxScanEntries||c.Err()!=nil{return errors.New("directory scan budget exceeded")}
    if entry.Type()&os.ModeSymlink!=0{continue}
    info,e:=entry.Info();if e!=nil{return e};st,ok:=info.Sys().(*syscall.Stat_t);if !ok{return errors.New("file identity unavailable")}
    if st.Dev!=rs.Dev{continue}
    if info.IsDir(){if e=walk(filepath.Join(path,entry.Name()),depth+1);e!=nil{return e};continue}
    if !info.Mode().IsRegular()||seen[st.Ino]{continue};seen[st.Ino]=true
    if st.Blocks>0{snap.bytes+=uint64(st.Blocks)*512}
   }
   if e==io.EOF{return nil};if e!=nil{return e}
  }
 }
 e=walk(root,0);return snap,e
}
func growthMetric(name string,a,b dirSnapshot,threshold float64)Metric{
 if a.at.IsZero()||a.identity!=b.identity||a.inode!=b.inode||b.at.Sub(a.at)<time.Minute||b.at.Sub(a.at)>24*time.Hour{return Metric{Name:name,Detail:"warming up"}}
 rate:=(float64(b.bytes)-float64(a.bytes))/(1<<20)/b.at.Sub(a.at).Hours()
 m:=Metric{Name:name,Detail:"up",Value:&rate,Unit:"mib_per_hour",AdvisoryDetail:fmt.Sprintf("allocated size %.1f MiB",float64(b.bytes)/(1<<20))}
 if rate>=threshold{m.Advisory=fmt.Sprintf("directory grew at %.1f MiB/hour between complete scans",rate)}
 return m
}

type Extras struct{last time.Time; cached []Metric; dirs map[string]dirSnapshot}
func(x *Extras) sample(ctx context.Context,c Config)[]Metric{
 if !x.last.IsZero()&&time.Since(x.last)<time.Duration(c.HardwareSeconds)*time.Second{return x.withAge()}
 x.last=time.Now();out:=[]Metric{}
 if c.Thermal{out=append(out,thermalMetrics()...)}
 if c.ECC{out=append(out,eccMetrics()...)}
 if c.GPU{out=append(out,gpuMetrics(ctx)...)}
 for _,dev:=range c.SmartDevices{out=append(out,smartMetrics(ctx,dev)...)}
 if x.dirs==nil{x.dirs=map[string]dirSnapshot{}}
 for _,p:=range c.GrowthDirs{
  name:="directory:"+p
  v,e:=scanDirectory(ctx,p)
  if e!=nil{delete(x.dirs,p);out=append(out,unknownMetric(name));continue}
  size:=float64(v.bytes)
  out=append(out,Metric{Name:name+":allocated",Detail:"up",Value:&size,Unit:"bytes"},growthMetric(name+":growth",x.dirs[p],v,c.GrowthMiBHour))
  x.dirs[p]=v
 }
 x.cached=out;return x.withAge()
}

func(x *Extras)withAge()[]Metric{
 if len(x.cached)==0{return nil}
 age:=time.Since(x.last).Seconds()
 out:=append([]Metric{},x.cached...)
 return append(out,Metric{Name:"hardware_sample_age",Detail:"up",Value:&age,Unit:"seconds"})
}

// Optional node_exporter textfile collector, no new listening socket.
func writePrometheus(path string,metrics []Metric,now time.Time,c Config)error{
 f,e:=os.CreateTemp(filepath.Dir(path),".nabiz-");if e!=nil{return e};defer os.Remove(f.Name())
 var b strings.Builder
 fmt.Fprintf(&b,"# HELP nabiz_sample_timestamp_seconds Unix timestamp of latest watchdog cycle.\n# TYPE nabiz_sample_timestamp_seconds gauge\nnabiz_sample_timestamp_seconds %d\n",now.Unix())
 for _,m:=range metrics{
  name:=strconv.Quote(m.Name)
  if m.Percent!=nil{fmt.Fprintf(&b,"nabiz_utilization_percent{metric=%s} %g\n",name,*m.Percent)}
  if m.Value!=nil{fmt.Fprintf(&b,"nabiz_measurement{metric=%s,unit=%s} %g\n",name,strconv.Quote(m.Unit),*m.Value)}
  status:=-1
  if m.Fault!=""{status=2}else if m.Advisory!=""{status=1}else if m.Percent!=nil{status=0;if *m.Percent>=c.Critical{status=2}else if *m.Percent>=c.Warning{status=1}}else if m.Detail=="up"||m.Detail=="active"{status=0}
  fmt.Fprintf(&b,"nabiz_signal_status{metric=%s} %d\n",name,status)
 }
 if _,e=f.WriteString(b.String());e==nil{e=f.Chmod(0644)}
 if ce:=f.Close();e==nil{e=ce};if e!=nil{return e}
 return os.Rename(f.Name(),path)
}
