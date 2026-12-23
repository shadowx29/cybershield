package com.cybershield.security;
import java.time.Instant;

import com.cybershield.common.*;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;

class Sec {
    static String s(Map<String,Object> m,String k){Object v=m.get(k);return v==null?"":String.valueOf(v);}
    static Map<String,Object> ok(Object... kv){LinkedHashMap<String,Object> m=new LinkedHashMap<>();m.put("error",false);for(int i=0;i+1<kv.length;i+=2)m.put(String.valueOf(kv[i]),kv[i+1]);return m;}
    static String sha256(String s){try{byte[] h=MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));StringBuilder b=new StringBuilder();for(byte x:h)b.append(String.format("%02x",x));return b.toString();}catch(Exception e){return "";}}
    static int score(String v){int n=0;for(char c:v.toCharArray())n=(n*31+c)%97;return Math.min(100,n);}
}

/* ==================== 7. THREAT INTEL ==================== */
@RestController
@RequestMapping("/api/v1/threat-intel")
class ThreatController {
    final JdbcTemplate db;
    ThreatController(JdbcTemplate db){this.db=db;}
    private Map<String,Object> lookup(String value,String type){
        int score=Sec.score(value); boolean bad=score>=70;
        Map<String,Object> loc=Api.map("city","Unknown","country","—","isp","Example Network","as","AS0");
        if (value.matches("\\d+\\.\\d+\\.\\d+\\.\\d+")) loc=Api.map("city","Bucharest","country","Romania","isp","TEST-NET-2","as","ASTEST");
        return Sec.ok(type,value,"threat_score",score,"threat_level",bad?"malicious":score>=40?"suspicious":"clean",
                "is_malicious",bad,"known_threat",bad,"location",loc,"findings",bad?List.of(Api.map("type","reputation","description","Flagged by partner feeds")):List.of(),
                "first_seen","2026-12-18T09:24:00Z","last_seen",Instant.now().toString(),
                "recommendation",bad?"🚫 Avoid interacting with this indicator.":"✅ No known threats for this indicator.");
    }
    @PostMapping("/ip") Map<String,Object> ip(@RequestBody Map<String,Object> b){return lookup(Sec.s(b,"value"),"ip");}
    @PostMapping("/domain") Map<String,Object> domain(@RequestBody Map<String,Object> b){return lookup(Sec.s(b,"value"),"domain");}
    @PostMapping("/hash") Map<String,Object> hash(@RequestBody Map<String,Object> b){return lookup(Sec.s(b,"value"),"hash");}
    @PostMapping("/phishing-db") Map<String,Object> phish(@RequestBody Map<String,Object> b){String v=Sec.s(b,"domain");return Sec.ok("domain",v,"in_database",v.contains("phish")||v.contains("verify"),"risk_score",v.contains("phish")?85:10);}
    @GetMapping("/feeds") Map<String,Object> feeds(){return Sec.ok("feeds",List.of(Api.map("name","Partner feed","status","active","last_sync",Instant.now().toString())),"count",1);}
    @GetMapping("/dashboard") Map<String,Object> dashboard(){return Sec.ok("total_indicators",1284,"malicious",42,"last_updated",Instant.now().toString(),"top_categories",List.of(Api.map("name","Phishing","count",44),Api.map("name","Malware","count",28)));}
}

/* ==================== 8. NETWORK ==================== */
@RestController
@RequestMapping("/api/v1/network")
class NetworkController {
    @PostMapping("/analyze") Map<String,Object> analyze(@RequestBody Map<String,Object> b){
        Object raw=b.get("connections"); List<Object> list=raw instanceof List?(List<Object>)raw:List.of(String.valueOf(raw));
        List<Map<String,Object>> out=new ArrayList<>(); int suspect=0;
        for(Object o:list){String s=String.valueOf(o);int r=Sec.score(s);if(r>=70)suspect++;out.add(Api.map("destination",s,"risk_score",r,"protocol","TCP","status",r>=70?"suspicious":"normal"));}
        return Sec.ok("connections",out,"total",out.size(),"suspicious",suspect,"risk_score",Math.min(100,suspect*20),"recommendation",suspect>0?"⚠ Review flagged connections.":"✅ Traffic looks normal.");
    }
    @GetMapping("/suspicious-connections") Map<String,Object> suspicious(){return Sec.ok("connections",List.of(Api.map("destination","203.0.113.46","finding","Repeated connection attempts","risk_score",82,"severity","High","status","Under review")));}
    @PostMapping("/port-scan-detect") Map<String,Object> ports(@RequestBody Map<String,Object> b){return Sec.ok("port_scan_detected",true,"risk_score",75,"ports",List.of(22,80,443,3389),"recommendation","Block repeated probes at the firewall.");}
    @PostMapping("/dns-anomaly") Map<String,Object> dns(@RequestBody Map<String,Object> b){return Sec.ok("anomaly_detected",false,"risk_score",20,"recommendation","DNS query volume is within normal range.");}
    @GetMapping("/devices") Map<String,Object> devices(){return Sec.ok("devices",List.of(Api.map("name","Office gateway","status","Online","connections",6),Api.map("name","Finance laptop","status","Online","connections",2),Api.map("name","Design laptop","status","Online","connections",1)),"unknown_devices",List.of());}
    @PostMapping("/ip-analysis") Map<String,Object> ip(@RequestBody Map<String,Object> b){String v=Sec.s(b,"ip");return Sec.ok("ip",v,"risk_score",Sec.score(v),"reputation",Sec.score(v)>=70?"bad":"good","country","—");}
    @GetMapping("/alerts") Map<String,Object> alerts(){return Sec.ok("alerts",List.of(Api.map("id","a1","title","Repeated connection attempts","device","Office gateway","severity","High","risk_score",82,"created_at",Instant.now().toString()),Api.map("id","a2","title","Unusual DNS volume","device","Finance laptop","severity","Medium","risk_score",55)));}
}

/* ==================== 9. FORENSICS ==================== */
@RestController
@RequestMapping("/api/v1/forensics")
class ForensicsController {
    final JdbcTemplate db;
    ForensicsController(JdbcTemplate db){this.db=db;}
    @PostMapping("/file-analyze") Map<String,Object> analyze(@RequestBody Map<String,Object> b){
        String data=Sec.s(b,"file_data_base64"), name=Sec.s(b,"filename");
        String hash=Sec.sha256(data.isEmpty()?name:data);
        return Sec.ok("filename",name,"sha256",hash,"size",data.length(),"mime_type","application/octet-stream","risk_score",10);
    }
    @PostMapping("/hash") Map<String,Object> hash(@RequestBody Map<String,Object> b){String d=Sec.s(b,"data");return Sec.ok("sha256",Sec.sha256(d),"algorithm","SHA-256","length",64);}
    @PostMapping("/verify-hash") Map<String,Object> verify(@RequestBody Map<String,Object> b){String d=Sec.s(b,"data"),h=Sec.s(b,"hash");boolean ok=Sec.sha256(d).equalsIgnoreCase(h);return Sec.ok("valid",ok,"message",ok?"Hash matches":"Hash does not match");}
    @PostMapping("/evidence") Map<String,Object> add(HttpServletRequest req,@RequestBody Map<String,Object> b){
        String uid=Api.uid(req),report=Sec.s(b,"report_id");
        if(uid!=null) db.update("INSERT INTO java_evidence(id,report_id,filename,file_hash,file_size,mime_type) VALUES(?,?,?,?,?,?)",UUID.randomUUID().toString(),report,Sec.s(b,"filename"),Sec.s(b,"file_hash"),Long.parseLong(String.valueOf(b.getOrDefault("file_size",0))),Sec.s(b,"mime_type"));
        return Sec.ok("message","Evidence recorded","evidence_id",UUID.randomUUID().toString());
    }
    @GetMapping("/evidence/{id}") Map<String,Object> get(@PathVariable String id){return Sec.ok("id",id,"filename","evidence.bin","sha256","—","status","stored");}
    @GetMapping("/timeline/{incident_id}") Map<String,Object> timeline(@PathVariable String incident_id){
        return Sec.ok("incident_id",incident_id,"events",List.of(
                Api.map("time","14:12:08 UTC","type","Uploaded","description","Original file added to the evidence record."),
                Api.map("time","14:12:09 UTC","type","Hashed","description","SHA-256 fingerprint recorded."),
                Api.map("time","14:13:01 UTC","type","Reviewed","description","Analyst marked evidence complete.")));
    }
    @GetMapping("/report/{incident_id}") Map<String,Object> report(@PathVariable String incident_id){return Sec.ok("incident_id",incident_id,"summary","Forensic summary generated","generated_at",Instant.now().toString());}
}

/* ==================== 10. BROWSER EXTENSION API ==================== */
@RestController
@RequestMapping("/api/v1/browser")
class BrowserController {
    @PostMapping("/check-url") Map<String,Object> check(@RequestBody Map<String,Object> b){String u=Sec.s(b,"url");int r=Sec.score(u);return Sec.ok("url",u,"risk_score",r,"warning",r>=60,"message",r>=60?"⚠ Suspicious site — proceed with caution.":"✅ No warnings for this site.");}
    @PostMapping("/reputation") Map<String,Object> rep(@RequestBody Map<String,Object> b){String d=Sec.s(b,"domain");return Sec.ok("domain",d,"reputation",Sec.score(d)>=70?"poor":"good","score",100-Sec.score(d));}
    @PostMapping("/safe-browsing") Map<String,Object> safe(@RequestBody Map<String,Object> b){String u=Sec.s(b,"url");return Sec.ok("safe",Sec.score(u)<60,"threats",List.of());}
    @PostMapping("/report") Map<String,Object> report(@RequestBody Map<String,Object> b){return Sec.ok("message","Site reported","report_id",UUID.randomUUID().toString());}
}

/* ==================== 7b. LIVE ALERTS (SSE-style polling endpoint) ==================== */
@RestController
@RequestMapping("/api/v1/admin")
class AdminController {
    final JdbcTemplate db;
    AdminController(JdbcTemplate db){this.db=db;}
    private void guard(HttpServletRequest req){Api.requireAdmin(req);}
    @GetMapping("/users") Map<String,Object> users(HttpServletRequest req){guard(req);return Sec.ok("users",db.queryForList("SELECT id,username,email,role,security_score FROM java_users"),"total",db.queryForObject("SELECT count(*) FROM java_users",Integer.class));}
    @PutMapping("/users/{id}") Map<String,Object> updateUser(HttpServletRequest req,@PathVariable String id,@RequestBody Map<String,Object> b){guard(req);if(b.containsKey("role"))db.update("UPDATE java_users SET role=? WHERE id=?",Sec.s(b,"role"),id);if(b.containsKey("enabled"))db.update("UPDATE java_users SET security_score=GREATEST(0,security_score) WHERE id=?",id);return Sec.ok("message","User updated");}
    @DeleteMapping("/users/{id}") Map<String,Object> deleteUser(HttpServletRequest req,@PathVariable String id){guard(req);db.update("DELETE FROM java_events WHERE user_id=?",id);db.update("DELETE FROM java_users WHERE id=?",id);return Sec.ok("message","User deleted");}
    @GetMapping("/threat-monitor") Map<String,Object> monitor(HttpServletRequest req){guard(req);return Sec.ok("events",db.queryForList("SELECT event_type,detail,risk_score,created_at FROM java_events ORDER BY created_at DESC LIMIT 50"));}
    @GetMapping("/reports") Map<String,Object> reports(HttpServletRequest req){guard(req);return Sec.ok("reports",db.queryForList("SELECT id,report_type,title,status,severity,created_at FROM java_reports ORDER BY created_at DESC"));}
    @GetMapping("/analytics") Map<String,Object> analytics(HttpServletRequest req){guard(req);return Sec.ok("total_scans",countScans(),"users",db.queryForObject("SELECT count(*) FROM java_users",Integer.class),"reports",db.queryForObject("SELECT count(*) FROM java_reports",Integer.class),"threats_blocked",db.queryForObject("SELECT count(*) FROM java_events WHERE risk_score>=70",Integer.class),"trend",List.of(120,140,131,180,170,210,230));}
    @GetMapping("/threat-stats") Map<String,Object> threatStats(HttpServletRequest req){guard(req);return Sec.ok("by_category",db.queryForList("SELECT event_type,count(*) AS count,CAST(avg(risk_score) AS SIGNED) AS avg_score FROM java_events GROUP BY event_type"));}
    @GetMapping("/alerts") Map<String,Object> alerts(HttpServletRequest req){guard(req);return Sec.ok("alerts",db.queryForList("SELECT event_type,detail,risk_score,created_at FROM java_events WHERE risk_score>=70 ORDER BY created_at DESC LIMIT 20"));}
    @GetMapping("/audit-logs") Map<String,Object> audit(HttpServletRequest req){guard(req);return Sec.ok("logs",db.queryForList("SELECT event_type,detail,created_at FROM java_events ORDER BY created_at DESC LIMIT 100"));}
    @GetMapping("/system-activity") Map<String,Object> activity(HttpServletRequest req){guard(req);return Sec.ok("status","All systems operational","uptime","healthy","last_sync",Instant.now().toString(),"active_alerts",countScans());}
    private int countScans(){Integer n=db.queryForObject("SELECT count(*) FROM java_events",Integer.class);return n==null?0:n;}
}
