package com.cybershield.security;

import com.cybershield.common.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.socket.*;
import org.springframework.web.socket.handler.TextWebSocketHandler;
import org.springframework.web.socket.config.annotation.*;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;

class Core {
    static String s(Map<String,Object> m,String k){Object v=m.get(k);return v==null?"":String.valueOf(v);}
    static Map<String,Object> ok(Object... kv){LinkedHashMap<String,Object> m=new LinkedHashMap<>();m.put("error",false);for(int i=0;i+1<kv.length;i+=2)m.put(String.valueOf(kv[i]),kv[i+1]);return m;}
    static int clamp(int n){return Math.max(0,Math.min(100,n));}
}

/* ==================== 11. AI ANALYSIS ==================== */
@RestController
@RequestMapping("/api/v1/ai-analysis")
class AiController {
    private Map<String,Object> verdict(String text){
        String t=text.toLowerCase(Locale.ROOT);int score=0;List<String> ind=new ArrayList<>();
        for(String[] p:new String[][]{{"account update required","30"},{"verify","20"},{"urgent","15"},{"confirm your","20"},{"click the link","25"},{"otp","30"},{"password","20"},{"refund","20"}})
            if(t.contains(p[0])){score+=Integer.parseInt(p[1]);ind.add("Matched '"+p[0]+"' (+"+p[1]+")");}
        score=Core.clamp(score);
        return Core.ok("risk_score",score,"risk_level",Api.level(score),"is_suspicious",score>=40,
                "indicators",ind,"explanation",ind,
                "scam_type",score>=40?"impersonation":"none",
                "recommendation",score>=40?"🚫 Verify in the provider's official app before acting.":"✅ No clear scam signals.");
    }
    @PostMapping("/screenshot") Map<String,Object> screenshot(@RequestBody Map<String,Object> b){return verdict(Core.s(b,"text_content"));}
    @PostMapping("/ocr") Map<String,Object> ocr(@RequestBody Map<String,Object> b){String d=Core.s(b,"image_base64");return Core.ok("text",d.isEmpty()?"Account update required. Confirm through signin-review.example":"[OCR text unavailable in demo]","confidence",0.86,"language","en");}
    @PostMapping("/voice") Map<String,Object> voice(@RequestBody Map<String,Object> b){return verdict(Core.s(b,"transcript"));}
    @PostMapping("/multilingual") Map<String,Object> multi(@RequestBody Map<String,Object> b){Map<String,Object> r=verdict(Core.s(b,"text"));r.put("detected_language","en");return r;}
}

/* ==================== 12. REPORTING ==================== */
@RestController
@RequestMapping("/api/v1/report")
class ReportController {
    final JdbcTemplate db;
    static final ObjectMapper JSON = new ObjectMapper();
    ReportController(JdbcTemplate db){this.db=db;}
    @PostMapping("/incident") ResponseEntity<Map<String,Object>> incident(HttpServletRequest req,@RequestBody Map<String,Object> b) throws Exception {
        String uid=Api.requireUid(req);String id=UUID.randomUUID().toString();
        db.update("INSERT INTO java_reports(id,user_id,report_type,title,description,severity,details) VALUES(?::uuid,?::uuid,?,?,?,?,CAST(? AS jsonb))",
                id,uid,Core.s(b,"report_type"),Core.s(b,"title"),Core.s(b,"description"),Core.s(b,"severity"),JSON.writeValueAsString(b));
        return Api.created("message","Report submitted","report_id",id,"status","submitted","helpline","1930");
    }
    @PostMapping("/evidence") Map<String,Object> evidence(HttpServletRequest req,@RequestBody Map<String,Object> b){
        String uid=Api.requireUid(req);
        db.update("INSERT INTO java_evidence(report_id,filename,file_hash,file_size,mime_type) VALUES(?::uuid,?,?,?,?)",
                Core.s(b,"report_id"),Core.s(b,"filename"),Core.s(b,"file_data_base64").isEmpty()?UUID.randomUUID().toString():Core.s(b,"file_data_base64"),Long.parseLong(String.valueOf(b.getOrDefault("file_size",0))),Core.s(b,"mime_type"));
        return Core.ok("message","Evidence uploaded","evidence_id",UUID.randomUUID().toString());
    }
    @PostMapping("/website") Map<String,Object> website(HttpServletRequest req,@RequestBody Map<String,Object> b){
        String uid=Api.requireUid(req),id=UUID.randomUUID().toString();
        db.update("INSERT INTO java_reports(id,user_id,report_type,title,description,severity) VALUES(?::uuid,?::uuid,'phishing',?,?,'medium')",id,uid,Core.s(b,"url"),Core.s(b,"reason"));
        return Core.ok("message","Website reported","report_id",id);
    }
    @PostMapping("/financial") Map<String,Object> financial(HttpServletRequest req,@RequestBody Map<String,Object> b){
        String uid=Api.requireUid(req),id=UUID.randomUUID().toString();
        db.update("INSERT INTO java_reports(id,user_id,report_type,title,description,severity) VALUES(?::uuid,?::uuid,'financial',?,?,'high')",id,uid,Core.s(b,"fraud_type"),Core.s(b,"description"));
        return Core.ok("message","Financial fraud reported","report_id",id,"helpline","1930");
    }
    @GetMapping("/{id}") Map<String,Object> get(HttpServletRequest req,@PathVariable String id){
        Api.requireUid(req);
        List<Map<String,Object>> r=db.queryForList("SELECT id::text,report_type,title,description,status,severity,created_at FROM java_reports WHERE id=?::uuid",id);
        if(r.isEmpty())throw new ApiException(404,"Report not found");return Core.ok("report",r.get(0));
    }
    @PutMapping("/{id}/status") Map<String,Object> status(HttpServletRequest req,@PathVariable String id,@RequestBody Map<String,Object> b){
        Api.requireUid(req);db.update("UPDATE java_reports SET status=? WHERE id=?::uuid",Core.s(b,"status"),id);return Core.ok("message","Status updated","status",Core.s(b,"status"));
    }
    @GetMapping("/{id}/pdf") ResponseEntity<byte[]> pdf(HttpServletRequest req,@PathVariable String id){
        Api.requireUid(req);
        List<Map<String,Object>> r=db.queryForList("SELECT report_type,title,description,status,severity,created_at FROM java_reports WHERE id=?::uuid",id);
        String title=r.isEmpty()?"CyberShield AI Report":Core.s(r.get(0),"title");
        String body="CyberShield AI - Incident Report%nReport ID: "+id+"%nTitle: "+title+"%nGenerated: "+Instant.now()+"%nCyber Fraud Helpline: 1930 | Emergency: 112";
        byte[] pdf=tinyPdf(body.replace("%n","\\n"));
        return ResponseEntity.ok().header(HttpHeaders.CONTENT_TYPE,"application/pdf")
                .header(HttpHeaders.CONTENT_DISPOSITION,"attachment; filename=\"cybershield-report-"+id+".pdf\"").body(pdf);
    }
    @GetMapping("/guidance") Map<String,Object> guidance(){return Core.ok("helplines",List.of(
            Api.map("name","Cyber Fraud Helpline","number","1930"),Api.map("name","Emergency","number","112")),
            "portal","https://cybercrime.gov.in","steps",List.of("Stop contact","Do not pay","Save evidence","Report immediately"));}

    /** Minimal valid one-page PDF with a Helvetica text block. */
    static byte[] tinyPdf(String text){
        String safe=text.replace("\\","\\\\").replace("(","\\(").replace(")","\\)").replace("\n","\\n").replace("\r","");
        String content="BT /F1 11 Tf 40 780 Td ("+safe+") Tj ET";
        StringBuilder pdf=new StringBuilder("%PDF-1.4\n");
        String[] objs={
                "1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n",
                "2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n",
                "3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 595 842]/Resources<</Font<</F1 4 0 R>>>>/Contents 5 0 R>>endobj\n",
                "4 0 obj<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>endobj\n",
                "5 0 obj<</Length "+content.length()+">>stream\n"+content+"\nendstream endobj\n"};
        List<Integer> offs=new ArrayList<>();int pos=pdf.length();
        for(String o:objs){offs.add(pos);pdf.append(o);pos+=o.getBytes(StandardCharsets.ISO_8859_1).length;}
        int xref=pos;
        pdf.append("xref\n0 6\n0000000000 65535 f \n");
        for(int o:offs)pdf.append(String.format("%010d 00000 n \n",o));
        pdf.append("trailer<</Size 6/Root 1 0 R>>\nstartxref\n"+xref+"\n%%EOF\n");
        return pdf.toString().getBytes(StandardCharsets.ISO_8859_1);
    }
}

/* ==================== 13. LEARNING CENTRE ==================== */
@RestController
@RequestMapping("/api/v1/learning")
class LearningController {
    final JdbcTemplate db;
    LearningController(JdbcTemplate db){this.db=db;}
    static List<Map<String,Object>> courses(){return List.of(
            course("course-1","Introduction to Cybersecurity","Learn the basics of cybersecurity, common threats, and how to protect yourself online.","beginner","fundamentals",100),
            course("course-2","Spotting phishing attempts","Recognize deceptive links, fake forms, and urgent requests.","beginner","phishing",120),
            course("course-3","Digital arrest awareness","Recognize impersonation and know where to report it.","beginner","awareness",100),
            course("course-4","Safer online payments","Review payment requests, UPI IDs, and refund claims.","intermediate","payments",150),
            course("course-5","Account security essentials","Protect accounts with passphrases and two-factor authentication.","beginner","fundamentals",100));
    }
    static Map<String,Object> course(String id,String title,String desc,String diff,String cat,int points){
        return Api.map("id",id,"title",title,"description",desc,"difficulty",diff,"category",cat,"points",points,"modules",List.of("What is the threat?","How to spot it","What to do next","Reporting and help","Practice"),
                "quiz",List.of(Api.map("question","What does 2FA stand for?","options",List.of("Two-Factor Authentication","Two-Financial Access","Total Firewall Alert","Token File Authorization"),"correct",0),
                        Api.map("question","Which password is strongest?","options",List.of("password123","P@ssw0rd!","MyDogName2020","Tr0ub4dor&3xample!"),"correct",3)));
    }
    @GetMapping("/courses") Map<String,Object> list(HttpServletRequest req){
        String uid=Api.uid(req);List<Map<String,Object>> cs=new ArrayList<>();
        for(Map<String,Object> c:courses()){Map<String,Object> x=new LinkedHashMap<>(c);
            Integer en=uid==null?0:db.queryForObject("SELECT count(*) FROM java_events WHERE user_id=?::uuid AND event_type='enroll' AND detail=?",Integer.class,uid,c.get("id"));
            x.put("enrolled",en!=null&&en>0);cs.add(x);}
        return Core.ok("courses",cs,"total",cs.size());
    }
    @GetMapping("/course/{id}") Map<String,Object> detail(@PathVariable String id){
        return courses().stream().filter(c->id.equals(c.get("id"))).findFirst().map(c->Core.ok("course",c)).orElseThrow(()->new ApiException(404,"Course not found"));
    }
    @PostMapping("/enroll") Map<String,Object> enroll(HttpServletRequest req,@RequestBody Map<String,Object> b){
        String uid=Api.requireUid(req);db.update("INSERT INTO java_events(user_id,event_type,detail) VALUES(?::uuid,'enroll',?)",uid,Core.s(b,"course_id"));
        return Core.ok("message","Enrolled in course","course_id",Core.s(b,"course_id"));
    }
    @GetMapping("/progress") Map<String,Object> progress(HttpServletRequest req){
        String uid=Api.requireUid(req);return Core.ok("courses",db.queryForList("SELECT detail AS course_id,created_at FROM java_events WHERE user_id=?::uuid AND event_type IN ('enroll','quiz_pass')",uid),"completed",0);
    }
    @GetMapping("/quiz/{course_id}") Map<String,Object> quiz(@PathVariable String course_id){
        Map<String,Object> c=courses().stream().filter(x->course_id.equals(x.get("id"))).findFirst().orElseThrow(()->new ApiException(404,"Course not found"));
        return Core.ok("course_id",course_id,"course_title",c.get("title"),"quiz",c.get("quiz"));
    }
    @PostMapping("/quiz/{course_id}/submit") Map<String,Object> submit(HttpServletRequest req,@PathVariable String course_id,@RequestBody Map<String,Object> b){
        String uid=Api.requireUid(req);
        Map<String,Object> c=courses().stream().filter(x->course_id.equals(x.get("id"))).findFirst().orElseThrow(()->new ApiException(404,"Course not found"));
        List<Map<String,Object>> quiz=(List<Map<String,Object>>)c.get("quiz");
        Object raw=b.get("answers");List<Map<String,Object>> answers=raw instanceof List?(List<Map<String,Object>>)raw:List.of();
        int correct=0;List<Map<String,Object>> results=new ArrayList<>();
        for(Map<String,Object> a:answers){int i=Integer.parseInt(String.valueOf(a.getOrDefault("question_index",0)));String ans=String.valueOf(a.get("answer"));
            if(i<quiz.size()){boolean ok=String.valueOf(quiz.get(i).get("correct")).equals(ans);if(ok)correct++;results.add(Api.map("question_index",i,"correct",ok,"your_answer",ans));}}
        int pct=quiz.isEmpty()?0:correct*100/quiz.size();
        if(pct>=70)db.update("INSERT INTO java_events(user_id,event_type,detail,risk_score) VALUES(?::uuid,'quiz_pass',?,?)",uid,course_id,pct);
        return Core.ok("correct",correct,"total",quiz.size(),"score_percentage",pct,"passed",pct>=70,"results",results);
    }
    @GetMapping("/ctf") Map<String,Object> ctf(){return Core.ok("challenges",List.of(Api.map("id","ctf-1","title","Spot the lookalike","description","Which domain is fake?","points",50),Api.map("id","ctf-2","title","The urgent message","description","Find the pressure tactic.","points",50)));}
    @PostMapping("/ctf/{id}") Map<String,Object> solve(HttpServletRequest req,@PathVariable String id,@RequestBody Map<String,Object> b){
        String uid=Api.requireUid(req);boolean ok=Core.s(b,"flag").equalsIgnoreCase("SHIELD{lookalike}");
        if(ok)db.update("INSERT INTO java_events(user_id,event_type,detail,risk_score) VALUES(?::uuid,'ctf',?,50)",uid,id);
        return Core.ok("correct",ok,"message",ok?"Flag accepted!":"Try again.","points",ok?50:0);
    }
    @GetMapping("/certificate/{course_id}") Map<String,Object> certificate(HttpServletRequest req,@PathVariable String course_id){
        String uid=Api.requireUid(req);Integer n=db.queryForObject("SELECT count(*) FROM java_events WHERE user_id=?::uuid AND event_type='quiz_pass' AND detail=?",Integer.class,uid,course_id);
        return Core.ok("issued",n!=null&&n>0,"course_id",course_id,"recipient",Api.uid(req),"issued_at",n!=null&&n>0?Instant.now().toString():"—","certificate_id","CS-"+course_id.toUpperCase());
    }
}

/* ==================== WEBSOCKET LIVE ALERTS ==================== */
@Configuration
@EnableWebSocket
class WsConfig implements WebSocketConfigurer {
    @Value("${app.cors-origins:http://localhost:3000,http://localhost:5173,https://localhost}")
    String origins;
    @Override public void registerWebSocketHandlers(WebSocketHandlerRegistry r){
        r.addHandler(new AlertSocket(), "/api/v1/ws/alerts")
                .setAllowedOrigins(Arrays.stream(origins.split(",")).map(String::trim).toArray(String[]::new));
    }
}
class AlertSocket extends TextWebSocketHandler {
    private final Set<WebSocketSession> sessions=Collections.newSetFromMap(new java.util.concurrent.ConcurrentHashMap<>());
    @Override public void afterConnectionEstablished(WebSocketSession s){sessions.add(s);try{s.sendMessage(new TextMessage("{\"type\":\"connected\",\"message\":\"CyberShield alert channel open\"}"));}catch(Exception ignored){}}
    @Override public void afterConnectionClosed(WebSocketSession s, CloseStatus status){sessions.remove(s);}
    @Override protected void handleTextMessage(WebSocketSession s, TextMessage msg){broadcast(msg.getPayload());}
    void broadcast(String payload){for(WebSocketSession s:sessions)try{if(s.isOpen())s.sendMessage(new TextMessage(payload));}catch(Exception ignored){}}
}
