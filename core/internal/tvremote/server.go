package tvremote

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"resigate/core/internal/engine"
	"resigate/core/internal/gateway"
	"resigate/core/internal/split"
)

// Server provides a zero-dependency Russian LAN Web Companion UI for Android TV remote control.
type Server struct {
	eng *engine.Engine
	mu  sync.Mutex
	srv *http.Server
	url string
}

func New(eng *engine.Engine) *Server {
	return &Server{eng: eng}
}

func (s *Server) Start(port int) (string, error) {
	if port <= 0 {
		port = 17899
	}
	s.mu.Lock()
	if s.srv != nil && s.url != "" && strings.HasSuffix(s.url, fmt.Sprintf(":%d", port)) {
		existing := s.url
		s.mu.Unlock()
		return existing, nil
	}
	s.mu.Unlock()
	s.Stop()

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/snapshot", s.handleSnapshot)
	mux.HandleFunc("/api/rotate", s.handleRotate)
	mux.HandleFunc("/api/scan", s.handleScan)
	mux.HandleFunc("/api/blacklist", s.handleBlacklist)
	mux.HandleFunc("/api/rule", s.handleAddRule)
	mux.HandleFunc("/api/countries", s.handleCountries)
	mux.HandleFunc("/api/leaktest", s.handleLeakTest)
	mux.HandleFunc("/api/speedtest", s.handleSpeedTest)
	mux.HandleFunc("/api/blockcheck", s.handleBlockCheck)
	mux.HandleFunc("/api/rotate-identity", s.handleRotateIdentity)
	mux.HandleFunc("/api/preset", s.handlePreset)
	mux.HandleFunc("/api/youtube-mode", s.handleYouTubeMode)
	mux.HandleFunc("/proxy.pac", s.handleProxyPAC)

	ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		return "", err
	}

	httpSrv := &http.Server{
		Handler:           requireLANMiddleware(mux),
		ReadHeaderTimeout: 5 * time.Second,
	}

	lanIP := engine.DetectLocalIPv4()
	if lanIP == "" {
		lanIP = "127.0.0.1"
	}
	url := fmt.Sprintf("http://%s:%d", lanIP, port)

	s.mu.Lock()
	s.srv = httpSrv
	s.url = url
	s.mu.Unlock()

	s.eng.SetTVRemoteURL(url)
	go func() {
		_ = httpSrv.Serve(ln)
	}()
	return url, nil
}

func (s *Server) Stop() {
	s.mu.Lock()
	srv := s.srv
	s.srv = nil
	s.url = ""
	s.mu.Unlock()
	s.eng.SetTVRemoteURL("")
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			_ = srv.Close()
		}
	}
}

func requireLANMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		if !gateway.IsLANIP(net.ParseIP(host)) {
			http.Error(w, "LAN access only", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleProxyPAC(w http.ResponseWriter, r *http.Request) {
	cfg := s.eng.GetConfig()
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host == "" {
		host = engine.DetectLocalIPv4()
	}
	if host == "" {
		host = "127.0.0.1"
	}
	proxyAddr := fmt.Sprintf("%s:%d", host, cfg.GatewayPort)
	w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
	_, _ = w.Write([]byte(s.eng.BuildProxyPAC(proxyAddr)))
}

func (s *Server) handleSnapshot(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.eng.Snapshot())
}

func (s *Server) handleRotate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	idx, err := s.eng.RotateSlot()
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "primarySlot": idx})
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	go s.eng.TriggerScan()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
}

func (s *Server) handleLeakTest(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 22*time.Second)
	defer cancel()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.eng.RunLeakTest(ctx))
}

func (s *Server) handleSpeedTest(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 32*time.Second)
	defer cancel()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "results": s.eng.RunSpeedTest(ctx)})
}

func (s *Server) handleBlockCheck(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.eng.RunBlockCheck(ctx))
}

func (s *Server) handleRotateIdentity(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	desc, err := s.eng.RotateIdentity()
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "identity": desc})
}

func (s *Server) handlePreset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Preset string `json:"preset"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	cfg := s.eng.GetConfig()
	switch strings.ToLower(strings.TrimSpace(req.Preset)) {
	case "privacy", "private":
		cfg.KillSwitch = true
		cfg.BlockQUIC = true
		cfg.MultiHop = true
		cfg.StrictMultiHop = true
		cfg.StrictEncryptedDNS = true
		cfg.GeoMatchedDNS = true
		cfg.BlockWebRTCStun = true
		cfg.BlockLocalProbes = true
		cfg.AutoRotateMinutes = 20
		cfg.StrictGoldExitOnly = true
		cfg.TransportMasking = true
		cfg.StealthTCPFingerprint = true
		cfg.SanitizeProxyHeaders = true
		cfg.DpiTlsRecordSplit = true
		cfg.DpiCircularOrchestrator = true
		cfg.DpiWssizeHandshake = true
		cfg.DpiUdpBlobs = true
		cfg.DPIDirectFastLane = false
		cfg.DNSUseDHCPForDirect = false
		cfg.DNSServers = []string{"1.1.1.1", "9.9.9.9", "194.242.2.2"}
		cfg.Routing.Mode = split.ModeGlobal
		cfg.Routing.LoadBalanceMode = split.LoadBalanceIsolated
		cfg.Routing.BypassRUDomains = false
		cfg.Routing.YouTubeNoAds = false
		cfg.Routing.BlockAds = true
		cfg.Routing.PrivacyTelemetryShield = true
	case "balanced":
		cfg.KillSwitch = true
		cfg.BlockQUIC = true
		cfg.MultiHop = false
		cfg.StrictMultiHop = false
		cfg.StrictEncryptedDNS = false
		cfg.GeoMatchedDNS = true
		cfg.BlockWebRTCStun = true
		cfg.BlockLocalProbes = false
		cfg.AutoRotateMinutes = 0
		cfg.StrictGoldExitOnly = false
		cfg.TransportMasking = true
		cfg.StealthTCPFingerprint = true
		cfg.SanitizeProxyHeaders = true
		cfg.DpiTlsRecordSplit = true
		cfg.DpiCircularOrchestrator = true
		cfg.DpiWssizeHandshake = true
		cfg.DpiUdpBlobs = true
		cfg.DPIDirectFastLane = false
		cfg.DNSUseDHCPForDirect = true
		cfg.Routing.Mode = split.ModeSmartSplit
		cfg.Routing.LoadBalanceMode = split.LoadBalanceBalanced
		cfg.Routing.BypassRUDomains = true
		cfg.Routing.BlockAds = true
		cfg.Routing.PrivacyTelemetryShield = true
	case "speed", "streaming":
		cfg.KillSwitch = true
		cfg.BlockQUIC = true
		cfg.MultiHop = false
		cfg.StrictMultiHop = false
		cfg.StrictEncryptedDNS = false
		cfg.GeoMatchedDNS = true
		cfg.BlockWebRTCStun = false
		cfg.BlockLocalProbes = false
		cfg.AutoRotateMinutes = 0
		cfg.StrictGoldExitOnly = false
		cfg.TransportMasking = true
		cfg.StealthTCPFingerprint = true
		cfg.SanitizeProxyHeaders = true
		cfg.DpiTlsRecordSplit = true
		cfg.DpiCircularOrchestrator = true
		cfg.DpiWssizeHandshake = true
		cfg.DpiUdpBlobs = true
		cfg.DPIDirectFastLane = false
		cfg.DNSUseDHCPForDirect = true
		cfg.SoftEtherMultiTCP = 4
		cfg.SoftEtherUDPAccel = true
		cfg.TunFastPathNAT = true
		cfg.EnableWarpFastLayer = true
		cfg.EnableCommunityAutoScan = true
		cfg.AntiAIPadding = false
		cfg.Routing.Mode = split.ModeSmartSplit
		cfg.Routing.LoadBalanceMode = split.LoadBalanceAggressive
		cfg.Routing.BypassRUDomains = true
		cfg.Routing.BlockAds = true
		cfg.Routing.PrivacyTelemetryShield = false
		cfg.Routing.SmartTierRouting = true
	default:
		http.Error(w, "unsupported preset", http.StatusBadRequest)
		return
	}
	if err := s.eng.UpdateConfig(cfg); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "preset": req.Preset})
}

func (s *Server) handleYouTubeMode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		NoAds bool `json:"noAds"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	cfg := s.eng.GetConfig()
	cfg.Routing.YouTubeNoAds = req.NoAds
	if err := s.eng.UpdateConfig(cfg); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "noAds": req.NoAds})
}

func (s *Server) handleBlacklist(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	ip, err := s.eng.BlacklistCurrentNode("Заблокирован с пульта ТВ", 7*24*time.Hour)
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "blacklistedIp": ip})
}

func (s *Server) handleAddRule(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	var req struct {
		Type   string `json:"type"`
		Value  string `json:"value"`
		Action string `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ruleType := strings.ToLower(strings.TrimSpace(req.Type))
	ruleVal := strings.TrimSpace(req.Value)
	ruleAct := split.Action(strings.ToLower(strings.TrimSpace(req.Action)))
	if ruleVal == "" || len(ruleVal) > 253 {
		http.Error(w, "invalid rule value", http.StatusBadRequest)
		return
	}
	switch ruleType {
	case "domain", "suffix", "keyword":
	case "cidr":
		if _, _, err := net.ParseCIDR(ruleVal); err != nil {
			http.Error(w, "invalid cidr", http.StatusBadRequest)
			return
		}
	default:
		http.Error(w, "invalid rule type", http.StatusBadRequest)
		return
	}
	switch ruleAct {
	case split.ActionProxy, split.ActionDirect, split.ActionBlock:
	default:
		http.Error(w, "invalid rule action", http.StatusBadRequest)
		return
	}
	cfg := s.eng.GetConfig()
	cfg.Routing.CustomRules = append([]split.Rule{{
		Type:   ruleType,
		Value:  ruleVal,
		Action: ruleAct,
	}}, cfg.Routing.CustomRules...)
	_ = s.eng.UpdateConfig(cfg)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
}

func (s *Server) handleCountries(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	var req struct {
		Allowed []string `json:"allowed"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	clean := make([]string, 0, len(req.Allowed))
	seen := make(map[string]struct{}, len(req.Allowed))
	for _, rawCC := range req.Allowed {
		cc := strings.ToUpper(strings.TrimSpace(rawCC))
		if len(cc) != 2 || cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' {
			continue
		}
		if _, ok := seen[cc]; !ok {
			seen[cc] = struct{}{}
			clean = append(clean, cc)
			if len(clean) >= 64 {
				break
			}
		}
	}
	cfg := s.eng.GetConfig()
	cfg.Filter.AllowedCountries = clean
	_ = s.eng.UpdateConfig(cfg)
	go s.eng.TriggerScan()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(companionHTML))
}

const companionHTML = `<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ResiGate VPN — Пульт для ТВ</title>
<style>
  body{background:#090B10;color:#E6ECF5;font-family:system-ui,-apple-system,sans-serif;margin:0;padding:18px;max-width:680px;margin-inline:auto}
  .card{background:#121620;border:1px solid #1F2636;border-radius:16px;padding:16px;margin-bottom:14px}
  h1{font-size:20px;margin:0 0 6px;color:#10E5A0}
  .sub{color:#8B98B0;font-size:13px;margin:0 0 12px}
  .row{display:flex;gap:10px;flex-wrap:wrap}
  button{background:#10E5A0;color:#06120D;border:0;border-radius:10px;padding:10px 14px;font-weight:700;cursor:pointer}
  button.sec{background:#1D2434;color:#E6ECF5;border:1px solid #2A344B}
  button.danger{background:#EF4444;color:#fff}
  input,select{background:#0B0E15;color:#E6ECF5;border:1px solid #253047;border-radius:10px;padding:10px;flex:1}
  .slot{display:flex;justify-content:space-between;padding:8px 10px;border-radius:10px;background:#0C1018;margin-top:6px;border:1px solid #1D2536;font-size:13px}
  .gold{color:#10E5A0;font-weight:700}.silver{color:#F59E0B;font-weight:700}.fast{color:#38BDF8;font-weight:700}
  .proto{display:inline-block;font-size:10px;font-weight:700;padding:1px 5px;border-radius:5px;margin-left:5px;vertical-align:middle}
  .proto-udp{background:#0E2A3A;color:#38BDF8;border:1px solid #1E5A7A}
  .proto-tcp{background:#1A2030;color:#8B98B0;border:1px solid #2A344B}
</style>
</head>
<body>
  <div class="card">
    <h1>ResiGate VPN — Веб-пульт ТВ</h1>
    <p class="sub" id="status">Подключение к телевизору...</p>
    <div class="row">
      <button onclick="post('/api/rotate')">Сменить IP</button>
      <button class="danger" onclick="post('/api/blacklist')">В ЧС и сменить</button>
      <button class="sec" onclick="post('/api/scan')">Найти узлы</button>
    </div>
    <div class="row" style="margin-top:10px">
      <button class="sec" id="yt4k" onclick="post('/api/youtube-mode',{noAds:false})">YouTube: 4K Макс.</button>
      <button class="sec" id="ytnoads" onclick="post('/api/youtube-mode',{noAds:true})">YouTube: Без рекламы</button>
    </div>
  </div>
  <div class="card">
    <div style="font-weight:700;margin-bottom:8px">Добавить правило домена</div>
    <div class="row">
      <input id="dom" placeholder="youtube.com">
      <select id="act"><option value="proxy">ЧЕРЕЗ VPN</option><option value="direct">НАПРЯМУЮ</option><option value="block">БЛОКИРОВАТЬ</option></select>
      <button onclick="addRule()">Добавить</button>
    </div>
  </div>
  <div class="card">
    <div style="font-weight:700;margin-bottom:8px">Фильтр стран (коды через запятую, пусто = все)</div>
    <div class="row">
      <input id="cc" placeholder="JP,KR,US,DE">
      <button onclick="setCC()">Применить</button>
    </div>
  </div>
  <div class="card">
    <div style="font-weight:700;margin-bottom:4px">Активные слоты пула</div>
    <div id="slots"></div>
  </div>
<script>
function esc(v){return String(v==null?'':v).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
async function post(u,b){await fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:b?JSON.stringify(b):undefined});refresh();}
async function addRule(){const v=document.getElementById('dom').value.trim();if(!v)return;await post('/api/rule',{type:'suffix',value:v,action:document.getElementById('act').value});document.getElementById('dom').value='';}
async function setCC(){const raw=document.getElementById('cc').value.trim();const list=raw?raw.split(',').map(s=>s.trim().toUpperCase()).filter(Boolean):[];await post('/api/countries',{allowed:list});}
async function refresh(){
  const s=await (await fetch('/api/snapshot')).json();
  const ytSpd=s.youtubeSpeedKbps>0?' ('+(s.youtubeSpeedKbps/1000).toFixed(1)+'М)':'';
  const ytTxt=s.youtubeShadow?('YT Без рекламы'+ytSpd):('YT 4K'+ytSpd);
  document.getElementById('status').textContent=(s.statusText||'')+' • '+ytTxt+' • Шлюз '+(s.gatewayAddr||'')+' • Фейловеров: '+(s.totalFailovers||0);
  const b4k=document.getElementById('yt4k');const bna=document.getElementById('ytnoads');
  if(b4k&&bna){const noAds=(s.youtubeStatus==='ad_free'||s.youtubeStatus==='hunting'||s.youtubeShadow);b4k.className=noAds?'sec':'';bna.className=noAds?'':'sec';}
  const el=document.getElementById('slots');
  el.innerHTML=(s.slots||[]).map(sl=>{
    const cls=sl.tier==='GOLD'?'gold':(sl.tier==='FAST'?'fast':'silver');
    const pr=(sl.proto||'').toUpperCase();
    const prBadge=pr?'<span class="proto '+(pr==='UDP'?'proto-udp':'proto-tcp')+'">'+esc(pr)+'</span>':'';
    const spd=sl.speedKbps>0?' • '+(sl.speedKbps/1000).toFixed(1)+'М':'';
    return '<div class="slot"><span>#'+Number(sl.index+1)+(sl.active?' ★':'')+prBadge+' '+
      esc(sl.countryCode||'--')+' '+esc(sl.exitIp||'подключение...')+' ('+esc(sl.isp||'')+')</span><span class="'+cls+'">'+
      esc(sl.tier||'...')+' '+Number(sl.cleanOracles||0)+'/5 • '+Number(sl.latencyMs||0)+'мс'+spd+'</span></div>';
  }).join('');
}
refresh();setInterval(refresh,2500);
</script>
</body>
</html>`
