//go:build linux
package main

import(
 "context"
 "encoding/json"
 "errors"
 "os"
 "strings"
 "testing"
 "time"
)
func TestIndependentNotificationQueues(t *testing.T){
 dir:=t.TempDir();if e:=os.Chmod(dir,0700);e!=nil{t.Fatal(e)}
 failed:=0;received:=0
 ds:=[]*Destination{
  {name:"slack",key:"secret-slack",send:func(context.Context,Event)error{failed++;return errors.New("secret transport error")}},
  {name:"snmp",key:"receiver",send:func(context.Context,Event)error{received++;return nil}},
 }
 f,e:=openFanout(dir,"",ds,map[string][]string{"snmp":{"CRITICAL","RECOVERED"}});if e!=nil{t.Fatal(e)}
 f.emit(Event{Level:"WARNING",Metric:pct("disk:/",85)})
 f.emit(Event{Level:"CRITICAL",Metric:pct("disk:/",99)})
 f.flush(context.Background())
 if failed!=1||received!=1||len(ds[0].queue.data.Pending)!=2||len(ds[1].queue.data.Pending)!=0{t.Fatal(failed,received)}
 status:=channelStatus(dir,ds[0]);if status.Pending!=2||status.LastError!="delivery failed"{t.Fatal(status)}
 f.close()
 f,e=openFanout(dir,"",ds,nil);if e!=nil{t.Fatal(e)};defer f.close()
 if len(ds[0].queue.data.Pending)!=2||len(ds[1].queue.data.Pending)!=0{t.Fatal("restart lost or replayed wrong queue")}
}
func TestNotificationMigration(t *testing.T){
 dir:=t.TempDir();if e:=os.Chmod(dir,0700);e!=nil{t.Fatal(e)}
 old,e:=openSpool(dir,"legacy");if e!=nil{t.Fatal(e)}
 old.enqueue(Event{Level:"WARNING",Metric:pct("cpu",85)});old.data.LastCleanup=time.Now().UTC()
 if e=old.save();e!=nil{t.Fatal(e)};old.close()
 ds:=[]*Destination{{name:"slack",key:"legacy",legacy:true},{name:"teams",key:"new"}}
 f,e:=openFanout(dir,"legacy",ds,nil);if e!=nil{t.Fatal(e)}
 if len(ds[0].queue.data.Pending)!=1||len(ds[1].queue.data.Pending)!=0||f.control.data.LastCleanup.IsZero(){t.Fatal("migration incorrect")}
 f.close()
 f,e=openFanout(dir,"legacy",ds,nil);if e!=nil{t.Fatal(e)};defer f.close()
 if len(ds[0].queue.data.Pending)!=1{t.Fatal("duplicate migration")}
}
func TestTeamsAndSNMPSchema(t *testing.T){
 ev:=Event{Host:"host",Level:"WARNING",Metric:Metric{Name:"forecast:disk:/",Detail:"test"},At:time.Now()}
 b,e:=json.Marshal(teamsPayload(ev));if e!=nil||!strings.Contains(string(b),"application/vnd.microsoft.card.adaptive"){t.Fatal(string(b),e)}
 base:=".1.3.6.1.4.1.32473.1" // RFC documentation enterprise number, fixture only
 s:=SNMP{baseOID:base,mode:"inform",user:"test",target:"udp:127.0.0.1:162"}
 if !validEnterpriseBase(base)||validEnterpriseBase(".1.3.6.1.2.1.1.1"){t.Fatal("base validation")}
 args:=strings.Join(s.args(ev)," ")
 if !strings.Contains(args,base+".0.4")||!strings.Contains(args,base+".1.1.0 s host"){t.Fatal(args)}
 ev.Metric.Kind="pq_downgrade";if eventCode(ev)!=10{t.Fatal("PQ code")}
 s.mode="trap";s.engine="0x8000000001";if !strings.Contains(strings.Join(s.args(ev)," "),"-e 0x8000000001"){t.Fatal("trap engine")}
}
func TestRoutes(t *testing.T){
 if validateRoutes(map[string][]string{"slack":{"TEST"}})==nil||validateRoutes(map[string][]string{"unknown":{"WARNING"}})==nil{t.Fatal("invalid route")}
 if shouldRoute(map[string][]string{"email":{}},"email","CRITICAL")||!shouldRoute(nil,"slack","CRITICAL"){t.Fatal("route defaults")}
}
