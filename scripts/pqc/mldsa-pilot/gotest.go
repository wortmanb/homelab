package main
import ("crypto/tls";"crypto/x509";"fmt";"net/http";"os")
func main(){ pem,_:=os.ReadFile(os.Args[1]); p:=x509.NewCertPool(); p.AppendCertsFromPEM(pem)
 c:=&http.Client{Transport:&http.Transport{TLSClientConfig:&tls.Config{RootCAs:p}}}
 r,err:=c.Get(os.Args[2]); if err!=nil{fmt.Println("FAIL",err);return}; fmt.Println("OK",r.Status)}
