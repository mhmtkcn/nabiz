//go:build linux

package main

import (
 "context"
 "crypto/tls"
 "crypto/x509"
 "net/http"
 "net/http/httptest"
 "os"
 "path/filepath"
 "strings"
 "sync/atomic"
 "syscall"
 "testing"
 "time"
)

func TestHardwareFixtures(t *testing.T){
 m:=parseSMART("smart:/dev/nvme0n1",[]byte(`{"smart_status":{"passed":true},"temperature":{"current":35},"nvme_smart_health_information_log":{"critical_warning":2,"percentage_used":85,"media_errors":7,"available_spare":8,"available_spare_threshold":10}}`))
 if len(m)!=6||m[2].Fault==""||m[3].Advisory==""||m[5].Fault==""{t.Fatal(m)}
 m=parseSMART("smart",[]byte("{}"));if len(m)!=1||m[0].Detail!="measurement unavailable"{t.Fatal(m)}
 g:=parseGPU([]byte("0, 91, 90, 800, 1000, 2\n1, N/A, 0, 0, 2000, N/A\n"))
 if len(g)!=8||g[0].Advisory==""||g[2].Percent==nil||*g[2].Percent!=80||g[3].Advisory==""||g[4].Detail!="measurement unavailable"{t.Fatal(g)}
}
func TestGrowthAndPrometheus(t *testing.T){
 dir,e:=filepath.EvalSymlinks(t.TempDir());if e!=nil{t.Fatal(e)}
 if e=os.WriteFile(filepath.Join(dir,"file"),[]byte("x"),0600);e!=nil{t.Fatal(e)}
 if e=os.Link(filepath.Join(dir,"file"),filepath.Join(dir,"hardlink"));e!=nil{t.Fatal(e)}
 if e=os.Symlink("/etc",filepath.Join(dir,"symlink"));e!=nil{t.Fatal(e)}
 s,e:=scanDirectory(context.Background(),dir);if e!=nil{t.Fatal(e)}
 info,e:=os.Stat(filepath.Join(dir,"file"));if e!=nil{t.Fatal(e)}
 expected:=uint64(info.Sys().(*syscall.Stat_t).Blocks)*512
 if expected!=s.bytes{t.Fatal("hardlinks double-counted or symlink followed",expected,s.bytes)}
 a:=dirSnapshot{bytes:100<<20,identity:1,inode:2,at:time.Now()}
 b:=dirSnapshot{bytes:300<<20,identity:1,inode:2,at:a.at.Add(time.Hour)}
 m:=growthMetric("directory:test",a,b,100)
 if m.Value==nil||*m.Value!=200||m.Advisory==""{t.Fatal(m)}
 b.inode=3;if m=growthMetric("directory:test",a,b,100);m.Value!=nil{t.Fatal(m)}
 file:=filepath.Join(dir,"nabiz.prom")
 if e=writePrometheus(file,[]Metric{pct("cpu",90),unknownMetric("smart")},time.Now(),defaults());e!=nil{t.Fatal(e)}
 raw,e:=os.ReadFile(file);if e!=nil||!strings.Contains(string(raw),`nabiz_signal_status{metric="cpu"} 1`)||!strings.Contains(string(raw),`nabiz_signal_status{metric="smart"} -1`){t.Fatal(string(raw),e)}
}
func TestHeartbeatHybrid(t *testing.T){
 var hits atomic.Int32
 srv:=httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){if r.Method!="GET"{t.Error(r.Method)};hits.Add(1);w.WriteHeader(204)}))
 srv.TLS=&tls.Config{MinVersion:tls.VersionTLS13,CurvePreferences:[]tls.CurveID{tls.X25519MLKEM768}}
 srv.StartTLS();defer srv.Close()
 t.Setenv("NABIZ_HEARTBEAT_URL",srv.URL+"/secret")
 h,e:=newHeartbeat("strict",60);if e!=nil{t.Fatal(e)}
 roots:=x509.NewCertPool();roots.AddCert(srv.Certificate())
 tr:=h.client.Transport.(*http.Transport);tr.TLSClientConfig.RootCAs=roots;defer tr.CloseIdleConnections()
 h.tick(context.Background());h.tick(context.Background())
 if h.failed||hits.Load()!=1{t.Fatal(h.failed,hits.Load())}
}
func TestExtensionConfig(t *testing.T){
 c:=defaults();c.SmartDevices=[]string{"/dev/../etc/passwd"};if validateExtensions(c)==nil{t.Fatal("bad device")}
 c=defaults();c.GrowthDirs=[]string{"/"};if validateExtensions(c)==nil{t.Fatal("root scan")}
 t.Setenv("NABIZ_SNMP_TARGET","127.0.0.1:162")
 t.Setenv("NABIZ_SNMP_ALLOW_CLASSICAL","1")
 if _,e:=newSNMP("strict");e==nil{t.Fatal("classical SNMP accepted in strict mode")}
 if !numericOID(".1.3.6.1.4.1.12345")||numericOID("-x")||numericOID(".1..3"){t.Fatal("OID validation")}
 t.Setenv("NABIZ_SMTP_ADDR","localhost:465")
 t.Setenv("NABIZ_SMTP_FROM","test@example.invalid\r\nBcc: bad@example.invalid")
 t.Setenv("NABIZ_SMTP_TO","to@example.invalid")
 if _,e:=newMailer("strict");e==nil{t.Fatal("SMTP header injection")}
 if endpointKey("https://example.invalid",nil,nil)!="https://example.invalid"{t.Fatal("existing webhook queue incompatible")}
}
