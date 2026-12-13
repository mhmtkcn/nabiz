//go:build linux

package main

import (
 "os"
 "path/filepath"
 "strings"
 "testing"
 "time"
)

func TestSpoolRestart(t *testing.T){
 dir:=t.TempDir();if e:=os.Chmod(dir,0700);e!=nil{t.Fatal(e)}
 s,e:=openSpool(dir,"https://example.invalid/secret");if e!=nil{t.Fatal(e)}
 if second,e:=openSpool(dir,"https://example.invalid/secret");e==nil{second.close();t.Fatal("double lock")}
 now:=time.Now().UTC();s.data.LastCleanup=now
 for _,level:=range []string{"WARNING","CRITICAL","RECOVERED"}{s.enqueue(Event{Host:"h",Level:level,Metric:pct("cpu",90),At:now})}
 if e=s.save();e!=nil{t.Fatal(e)};s.close()
 s,e=openSpool(dir,"https://example.invalid/secret");if e!=nil{t.Fatal(e)}
 if len(s.data.Pending)!=3||s.data.Pending[1].Level!="CRITICAL"||!s.data.LastCleanup.Equal(now){t.Fatal(s.data)}
 s.ack();if e=s.save();e!=nil{t.Fatal(e)};s.close()
 if x,e:=openSpool(dir,"https://example.invalid/other");e==nil{x.close();t.Fatal("destination change accepted")}
 b,e:=os.ReadFile(filepath.Join(dir,"state.json"));if e!=nil||strings.Contains(string(b),"secret"){t.Fatal("secret persisted or read failed",e)}
 s,e=openSpool(dir,"https://example.invalid/secret");if e!=nil{t.Fatal(e)};defer s.close()
 if len(s.data.Pending)!=2||s.data.Pending[0].Level!="CRITICAL"{t.Fatal(s.data)}
}
func TestSpoolBound(t *testing.T){
 s,e:=openSpool("","");if e!=nil{t.Fatal(e)}
 for i:=0;i<maxPending;i++{if s.enqueue(Event{Level:"REMEDIATION"}){t.Fatal("early drop")}}
 if !s.enqueue(Event{Level:"CRITICAL"})||len(s.data.Pending)!=maxPending{t.Fatal("overflow")}
}
func TestForecast(t *testing.T){
 now:=time.Now();p:=[]point{}
 for i:=0;i<6;i++{p=append(p,point{now.Add(time.Duration(i)*3*time.Minute),60+float64(i)*2})}
 e,ok:=predict(p);if !ok||e.hours<0.74||e.hours>0.76||e.r2<0.99{t.Fatal(e,ok)}
 if _,ok:=predict(p[:3]);ok{t.Fatal("short trend")}
 f:=Forecast{}
 for i,v:=range p{m:=f.observe(pct("disk:/",v.value),v.at,24,"disk-a");if i==5&&m.Advisory==""{t.Fatal(m)}}
 if m:=f.observe(pct("disk:/",72),now.Add(18*time.Minute),24,"disk-b");m.Advisory!=""{t.Fatal("reused history on new disk")}
}
func TestMountAndPressure(t *testing.T){
 mounts:="20 1 8:0 / / rw - ext4 /dev/sda rw\n21 20 8:1 / /my\\040disk rw - ext4 /dev/sdb rw\n"
 ok,e:=parseMount(strings.NewReader(mounts),"/my disk");if e!=nil||!ok{t.Fatal(ok,e)}
 ok,e=parseMount(strings.NewReader(mounts),"/my");if e!=nil||ok{t.Fatal(ok,e)}
 p:=parsePressure("memory","some avg10=11.00 avg60=0.00 total=1\nfull avg10=0.00 avg60=0.00 total=0\n")
 if len(p)!=2||p[0].Advisory==""||p[1].Detail!="up"{t.Fatal(p)}
}
func TestLinkErrors(t *testing.T){
 a:=linkCounters{"rx_errors":9,"tx_errors":2,"rx_dropped":0,"tx_dropped":2}
 b:=linkCounters{"rx_errors":10,"tx_errors":1,"rx_dropped":0,"tx_dropped":2}
 m:=linkIssues("eth0",a,b)
 if len(m)!=4||m[0].Advisory==""||m[1].Detail!="warming up or counter reset"||m[2].Detail!="up"{t.Fatal(m)}
}
