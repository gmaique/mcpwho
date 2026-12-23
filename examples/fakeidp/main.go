// Command fakeidp is a stand-in for Google's sign-in, for trying mcpwho's
// login on one machine without a Google Cloud project. It asks which person
// to be and signs an ID token saying so, with no password and no check of
// any kind. It must never be reachable by anyone but you.
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/gmaique/mcpwho/internal/jwks"
)

const keyID = "fakeidp-1"

var page = template.Must(template.New("signin").Parse(`<!doctype html>
<meta charset="utf-8"><title>Fake sign-in</title>
<body style="font-family:system-ui;max-width:28rem;margin:3rem auto">
<h1>Fake sign-in</h1>
<p>This is not Google. It signs in whoever you type, with no password.</p>
<form method="post">
{{range $name, $value := .}}<input type="hidden" name="{{$name}}" value="{{$value}}">{{end}}
<p><label>E-mail <input name="email" value="alice@example.com" size="30"></label></p>
<p><label>Workspace domain (hd), empty for a personal account <input name="hd" value="example.com"></label></p>
<button type="submit">Sign in</button>
</form>
</body>`))

type pending struct {
	claims  jwt.MapClaims
	expires time.Time
}

func main() {
	listen := flag.String("listen", "127.0.0.1:9102", "address to listen on")
	clientSecret := flag.String("client-secret", "fake-secret", "client secret mcpwho must present")
	flag.Parse()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal(err)
	}
	var mu sync.Mutex
	codes := map[string]pending{}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		keep := map[string]string{}
		for _, name := range []string{"client_id", "redirect_uri", "state", "nonce"} {
			keep[name] = q.Get(name)
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = page.Execute(w, keep)
	})
	mux.HandleFunc("POST /auth", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		form := r.PostForm
		now := time.Now()
		claims := jwt.MapClaims{
			"iss": "https://accounts.google.com", "aud": form.Get("client_id"), "nonce": form.Get("nonce"),
			"sub": "fake-" + form.Get("email"), "email": form.Get("email"), "email_verified": true,
			"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		}
		if hd := form.Get("hd"); hd != "" {
			claims["hd"] = hd
		}
		raw := make([]byte, 16)
		_, _ = rand.Read(raw)
		code := hex.EncodeToString(raw)
		mu.Lock()
		codes[code] = pending{claims: claims, expires: now.Add(time.Minute)}
		mu.Unlock()
		back := form.Get("redirect_uri") + "?" + url.Values{"code": {code}, "state": {form.Get("state")}}.Encode()
		http.Redirect(w, r, back, http.StatusSeeOther)
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
			return
		}
		mu.Lock()
		p, ok := codes[r.PostForm.Get("code")]
		delete(codes, r.PostForm.Get("code"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if !ok || time.Now().After(p.expires) || r.PostForm.Get("client_secret") != *clientSecret {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, p.claims)
		token.Header["kid"] = keyID
		signed, err := token.SignedString(key)
		if err != nil {
			http.Error(w, `{"error":"server_error"}`, http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": signed, "token_type": "Bearer"})
	})
	mux.HandleFunc("GET /certs", func(w http.ResponseWriter, _ *http.Request) {
		jwk, err := jwks.FromPublicKey(keyID, &key.PublicKey)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks.Set{Keys: []jwks.JWK{jwk}})
	})

	srv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Printf("fake sign-in listening on http://%s (not Google; signs in anyone)", *listen)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
