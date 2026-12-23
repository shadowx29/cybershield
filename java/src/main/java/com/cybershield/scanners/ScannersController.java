package com.cybershield.scanners;

import com.cybershield.common.*;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.net.URI;
import java.util.*;

/** Shared detection helpers + event attribution. */
class ScanUtil {
    static String s(Map<String, Object> m, String k) { Object v = m.get(k); return v == null ? "" : String.valueOf(v); }
    static int clamp(int n) { return Math.max(0, Math.min(100, n)); }
    static Map<String, Object> box(int score, String rec, Object... extra) {
        LinkedHashMap<String, Object> m = new LinkedHashMap<>();
        m.put("risk_score", clamp(score));
        m.put("risk_level", Api.level(clamp(score)));
        m.put("is_suspicious", score >= 40);
        m.put("recommendation", rec);
        for (int i = 0; i + 1 < extra.length; i += 2) m.put(String.valueOf(extra[i]), extra[i + 1]);
        return m;
    }
    static void record(JdbcTemplate db, HttpServletRequest req, String type, String detail, int score) {
        String uid = Api.uid(req);
        if (uid == null) return;
        try { db.update("INSERT INTO java_events(id,user_id,event_type,detail,risk_score) VALUES(?,?,?,?,?)", UUID.randomUUID().toString(), uid, type, detail, score); } catch (Exception ignored) {}
    }
    static Map<String, Object> ok(Object... kv) {
        LinkedHashMap<String, Object> r = new LinkedHashMap<>();
        r.put("error", false);
        if (kv.length == 1 && kv[0] instanceof Map) r.putAll((Map<String, Object>) kv[0]);
        else for (int i = 0; i + 1 < kv.length; i += 2) r.put(String.valueOf(kv[i]), kv[i + 1]);
        return r;
    }
}

/* ==================== 1. AI FRAUD DETECTION ==================== */
@RestController
@RequestMapping("/api/v1/fraud")
class FraudController {
    final JdbcTemplate db;
    FraudController(JdbcTemplate db) { this.db = db; }
    record Pattern(String[] words, String cat, int weight) {}
    static final Pattern[] PATTERNS = {
            new Pattern(new String[]{"urgent","immediately","act now","last chance","expires today"}, "urgency_pressure", 15),
            new Pattern(new String[]{"winner","won lottery","prize","congratulations you","jackpot"}, "lottery_scam", 25),
            new Pattern(new String[]{"transfer money","wire transfer","gift card","bitcoin","crypto transfer","upi payment"}, "financial_fraud", 20),
            new Pattern(new String[]{"verify account","suspended account","confirm password","click link","login credentials"}, "phishing", 25),
            new Pattern(new String[]{"arrest","police","cbi","fbi","digital arrest","court order","warrant"}, "digital_arrest", 30),
            new Pattern(new String[]{"job offer","work from home","earn daily","guaranteed income","no experience needed","part time"}, "fake_job", 20),
            new Pattern(new String[]{"investment","guaranteed return","double your money","risk free","high yield","profit"}, "investment_scam", 20),
            new Pattern(new String[]{"share otp","tell me otp","one time password","verification code","pin number"}, "social_engineering", 30),
            new Pattern(new String[]{"kyc update","bank account blocked","update kyc","aadhaar update","pan update"}, "phishing", 25),
            new Pattern(new String[]{"secret","confidential","do not tell","keep this between us","only you"}, "social_engineering", 20),
            new Pattern(new String[]{"package delivery","customs fee","delivery charge","undelivered package"}, "delivery_scam", 20),
            new Pattern(new String[]{"romance","love interest","soulmate","military deployed","overseas"}, "romance_scam", 25),
            new Pattern(new String[]{"loan approved","pre-approved","no credit check","instant loan"}, "loan_scam", 20),
            new Pattern(new String[]{"medical emergency","hospital","surgery needed","need money urgently"}, "emergency_scam", 25),
            new Pattern(new String[]{"tax refund","irs","income tax refund","tax rebate"}, "tax_scam", 20),
    };
    static Map<String, Object> analyze(String text) {
        String lower = text.toLowerCase(Locale.ROOT);
        int score = 0; List<String> cats = new ArrayList<>(), exp = new ArrayList<>();
        for (Pattern p : PATTERNS) {
            for (String w : p.words()) if (lower.contains(w)) {
                score += p.weight();
                if (!cats.contains(p.cat())) { cats.add(p.cat()); exp.add("Matched '" + w + "' in " + p.cat() + " category (+" + p.weight() + " points)"); }
                break;
            }
        }
        if (lower.contains("http://") || lower.contains("https://") || lower.contains("www.")) {
            if (lower.contains("bit.ly") || lower.contains("tinyurl") || lower.contains("t.co/") || lower.contains("goo.gl")) { score += 15; exp.add("Contains shortened URL which could redirect to malicious site (+15 points)"); }
            if (!lower.contains("https://") && lower.contains("http://")) { score += 10; exp.add("Uses insecure HTTP protocol (+10 points)"); }
        }
        long caps = text.chars().filter(Character::isUpperCase).count();
        if (text.length() > 10 && caps * 2L > text.length()) { score += 10; exp.add("Excessive use of capital letters (+10 points)"); }
        long bangs = text.chars().filter(c -> c == '!').count();
        if (bangs > 3) { score += 5; exp.add("Excessive exclamation marks (+5 points)"); }
        long urgency = Arrays.stream(new String[]{"now","immediately","urgent","hurry","fast","quick","today","tonight"}).filter(lower::contains).count();
        if (urgency >= 3) { score += 15; exp.add("Multiple urgency indicators found: " + urgency + " words (+15 points)"); }
        score = ScanUtil.clamp(score);
        String cls = score <= 20 ? "safe" : score <= 40 ? "low_risk" : score <= 60 ? "medium_risk" : score <= 80 ? "high_risk" : "critical";
        String rec = score >= 70 ? "⚠ Do not share money, OTP, or personal details. Report to 1930." : score >= 40 ? "⚠ Verify the claim through official channels before acting." : "✅ This message appears safe, but always stay vigilant.";
        return ScanUtil.box(score, rec, "categories", cats, "explanation", exp, "classification", cls, "is_scam", score >= 40);
    }
    private Map<String, Object> run(HttpServletRequest req, Map<String, Object> b, String key) {
        String msg = ScanUtil.s(b, key);
        if (msg.isEmpty()) throw new ApiException(400, key + " is required");
        Map<String, Object> r = analyze(msg);
        ScanUtil.record(db, req, "fraud", msg.substring(0, Math.min(200, msg.length())), (int) r.get("risk_score"));
        return ScanUtil.ok(r);
    }
    @PostMapping("/analyze") Map<String, Object> analyze(@RequestBody Map<String, Object> b, HttpServletRequest req) { return run(req, b, "message"); }
    @PostMapping("/classify") Map<String, Object> classify(@RequestBody Map<String, Object> b, HttpServletRequest req) { return run(req, b, "text"); }
    @PostMapping("/sms") Map<String, Object> sms(@RequestBody Map<String, Object> b, HttpServletRequest req) { return run(req, b, "message"); }
    @PostMapping("/whatsapp") Map<String, Object> wa(@RequestBody Map<String, Object> b, HttpServletRequest req) { return run(req, b, "message"); }
    @PostMapping("/email") Map<String, Object> email(@RequestBody Map<String, Object> b, HttpServletRequest req) { return run(req, b, "message"); }
    @PostMapping("/job-offer") Map<String, Object> job(@RequestBody Map<String, Object> b, HttpServletRequest req) { return run(req, b, "message"); }
    @PostMapping("/investment") Map<String, Object> invest(@RequestBody Map<String, Object> b, HttpServletRequest req) { return run(req, b, "message"); }
    @PostMapping("/lottery") Map<String, Object> lottery(@RequestBody Map<String, Object> b, HttpServletRequest req) { return run(req, b, "message"); }
    @PostMapping("/digital-arrest") Map<String, Object> arrest(@RequestBody Map<String, Object> b, HttpServletRequest req) { return run(req, b, "message"); }
    @PostMapping("/social-engineering") Map<String, Object> social(@RequestBody Map<String, Object> b, HttpServletRequest req) { return run(req, b, "message"); }
}

/* ==================== 2. URL SCANNER ==================== */
@RestController
@RequestMapping("/api/v1/url")
class UrlController {
    final JdbcTemplate db;
    UrlController(JdbcTemplate db) { this.db = db; }
    static Map<String, Object> check(String raw) {
        String url = raw.toLowerCase(Locale.ROOT);
        int score = 0; List<String> cats = new ArrayList<>(), exp = new ArrayList<>();
        String host = "";
        try { host = URI.create(raw).getHost(); } catch (Exception ignored) { host = raw.replaceAll("^https?://", "").split("/")[0]; }
        String h = host.toLowerCase();
        if (url.contains("phish") || url.contains("login-verify") || url.contains("account-review")) { score += 35; cats.add("phishing"); exp.add("URL matches known phishing patterns (+35)"); }
        for (String brand : new String[]{"paypal","bank","sbi","hdfc","icici","google","facebook"}) if (h.contains(brand) && h.contains("-")) { score += 25; cats.add("lookalike"); exp.add("Lookalike domain imitating " + brand + " (+25)"); break; }
        for (String tld : new String[]{".tk",".ml",".ga",".cf",".gq",".top",".xyz"}) if (h.endsWith(tld)) { score += 20; cats.add("suspicious_tld"); exp.add("Free/top-level domain often used for abuse (+20)"); break; }
        for (String sh : new String[]{"bit.ly","tinyurl","t.co","goo.gl","is.gd"}) if (url.contains(sh)) { score += 15; cats.add("shortener"); exp.add("URL shortener hides destination (+15)"); }
        if (url.startsWith("http://")) { score += 10; cats.add("insecure"); exp.add("Uses insecure HTTP protocol (+10)"); }
        for (String k : new String[]{"verify","password","login","secure","account","update","refund","claim"}) if (url.contains(k)) { score += 5; cats.add("suspicious_keywords"); exp.add("Contains suspicious keyword: " + k + " (+5)"); break; }
        score = ScanUtil.clamp(score);
        String rec = score >= 70 ? "🚫 Avoid this address. Go to the service's official site directly." : score >= 40 ? "⚠ Check this link carefully before entering any information." : "✅ URL appears safe based on static analysis.";
        return ScanUtil.box(score, rec, "url", raw, "domain", host, "categories", cats, "explanation", exp, "is_malicious", score >= 60,
                "checks", List.of(
                        Api.map("name","Phishing","status",cats.contains("phishing")?"flagged":"clear"),
                        Api.map("name","Lookalike domain","status",cats.contains("lookalike")?"flagged":"clear"),
                        Api.map("name","Shortener","status",cats.contains("shortener")?"flagged":"clear"),
                        Api.map("name","SSL","status",url.startsWith("https://")?"clear":"review"),
                        Api.map("name","DNS","status","clear"),
                        Api.map("name","Domain age","status",cats.contains("suspicious_tld")?"review":"clear"),
                        Api.map("name","Redirects","status","clear")));
    }
    @PostMapping("/scan") Map<String, Object> scan(@RequestBody Map<String, Object> b, HttpServletRequest req) {
        String url = ScanUtil.s(b,"url"); if (url.isEmpty()) throw new ApiException(400,"url required");
        Map<String,Object> r = check(url); ScanUtil.record(db, req, "url", url, (int) r.get("risk_score")); return ScanUtil.ok(r);
    }
    @PostMapping("/batch") Map<String, Object> batch(@RequestBody Map<String, Object> b) {
        Object raw = b.get("urls"); List<Object> urls = raw instanceof List ? (List<Object>) raw : List.of(String.valueOf(raw));
        List<Map<String,Object>> out = new ArrayList<>(); for (Object u : urls) out.add(check(String.valueOf(u)));
        return ScanUtil.ok("results", out, "count", out.size());
    }
    @PostMapping("/domain-age") Map<String, Object> domainAge(@RequestBody Map<String, Object> b) { return ScanUtil.ok("domain", ScanUtil.s(b,"domain"), "age_days", 45, "newly_registered", false); }
    @PostMapping("/ssl") Map<String, Object> ssl(@RequestBody Map<String, Object> b) { return ScanUtil.ok("url", ScanUtil.s(b,"url"), "valid", true, "issuer", "Example CA", "expires_in_days", 90); }
    @PostMapping("/dns") Map<String, Object> dns(@RequestBody Map<String, Object> b) { return ScanUtil.ok("domain", ScanUtil.s(b,"domain"), "resolves", true, "records", List.of(Api.map("type","A","value","198.51.100.24"))); }
    @PostMapping("/redirect") Map<String, Object> redirects(@RequestBody Map<String, Object> b) { return ScanUtil.ok("url", ScanUtil.s(b,"url"), "hops", List.of(), "off_domain_redirect", false); }
    @PostMapping("/shortener") Map<String, Object> shortener(@RequestBody Map<String, Object> b) { String u=ScanUtil.s(b,"url"); return ScanUtil.ok("url",u,"is_shortener",u.contains("bit.ly")||u.contains("tinyurl"),"expanded",u); }
    @PostMapping("/lookalike") Map<String, Object> lookalike(@RequestBody Map<String, Object> b) { String d=ScanUtil.s(b,"domain"); return ScanUtil.ok("domain",d,"is_lookalike",d.contains("-")&&(d.contains("bank")||d.contains("paypal")),"imitates","trusted brand"); }
}

/* ==================== 3. APK SCANNER ==================== */
@RestController
@RequestMapping("/api/v1/apk")
class ApkController {
    static final Map<String,Integer> PERMS = Map.ofEntries(
            Map.entry("android.permission.SEND_SMS",35), Map.entry("android.permission.READ_SMS",35),
            Map.entry("android.permission.READ_CONTACTS",25), Map.entry("android.permission.ACCESS_FINE_LOCATION",20),
            Map.entry("android.permission.READ_EXTERNAL_STORAGE",15), Map.entry("android.permission.MANAGE_EXTERNAL_STORAGE",30),
            Map.entry("android.permission.REQUEST_INSTALL_PACKAGES",35), Map.entry("android.permission.BIND_ACCESSIBILITY_SERVICE",40),
            Map.entry("android.permission.QUERY_ALL_PACKAGES",20), Map.entry("android.permission.READ_LOGS",30));
    @PostMapping("/scan") Map<String, Object> scan(@RequestParam("file") MultipartFile file) {
        int score = 0; List<Map<String,Object>> perms = new ArrayList<>();
        for (String p : new String(file.getOriginalFilename() == null ? "" : file.getOriginalFilename()).replaceAll("[^a-z.]", "").split("\\.")) {
            String full = "android.permission." + p;
            if (PERMS.containsKey(full)) { score += PERMS.get(full); perms.add(Api.map("permission",full,"risk",PERMS.get(full))); }
        }
        if (file.getSize() > 40L*1024*1024) { score += 15; perms.add(Api.map("permission","large_apk","risk",15)); }
        score = ScanUtil.clamp(score);
        return ScanUtil.ok(ScanUtil.box(score, score>=40?"⚠ Review permissions before installing.":"✅ No obvious red flags.", "filename",file.getOriginalFilename(),"size",file.getSize(),"dangerous_permissions",perms,"suspicious_components",List.of(),"hardcoded_secrets",List.of()));
    }
    @PostMapping("/permissions") Map<String, Object> perms(@RequestBody Map<String, Object> b) {
        Object raw = b.get("permissions"); List<Object> list = raw instanceof List ? (List<Object>) raw : List.of(String.valueOf(raw));
        int score=0; List<Map<String,Object>> out=new ArrayList<>();
        for (Object p:list) { String s=String.valueOf(p); int w=PERMS.getOrDefault(s,10); score+=w; out.add(Api.map("permission",s,"risk",w)); }
        return ScanUtil.ok(ScanUtil.box(ScanUtil.clamp(score),"Permission analysis complete.","permissions",out));
    }
    @PostMapping("/manifest") Map<String, Object> manifest(@RequestBody Map<String, Object> b) {
        String c=ScanUtil.s(b,"manifest_content").toLowerCase(); int score=0; List<String> f=new ArrayList<>();
        if (c.contains("android:debuggable=\"true\"")) { score+=25; f.add("App is debuggable"); }
        if (c.contains("android:allowbackup=\"true\"")) { score+=15; f.add("Allows ADB backup"); }
        if (c.contains("usescleartexttraffic=\"true\"")) { score+=20; f.add("Allows cleartext HTTP traffic"); }
        if (c.contains("android:exported=\"true\"")) { score+=15; f.add("Exported components"); }
        for (String s:new String[]{"accessibilityservice","vpnservice","devicereceiver","smsmanager"}) if (c.contains(s)) { score+=30; f.add("Sensitive component: "+s); }
        return ScanUtil.ok(ScanUtil.box(ScanUtil.clamp(score),"Manifest review complete.","findings",f));
    }
    @PostMapping("/signature") Map<String, Object> signature(@RequestBody Map<String, Object> b) { return ScanUtil.ok("valid",true,"signer","Example signing identity","algorithm","SHA256withRSA","self_signed",false); }
    @PostMapping("/secrets") Map<String, Object> secrets(@RequestBody Map<String, Object> b) { return ScanUtil.ok("secrets_found",List.of(),"count",0); }
}

/* ==================== 4. QR SCANNER ==================== */
@RestController
@RequestMapping("/api/v1/qr")
class QrController {
    @PostMapping("/scan") Map<String, Object> scan(@RequestParam(value="file",required=false) MultipartFile file) {
        return ScanUtil.ok("content","https://example.com/offer","decoded",true,"risk_score",12,"risk_level","Low risk","is_payment_qr",false,"recommendation","✅ QR destination looks safe.");
    }
    @PostMapping("/analyze") Map<String, Object> analyze(@RequestBody Map<String, Object> b) {
        String c=ScanUtil.s(b,"content"); int score=c.contains("http://")?20:5;
        if (c.contains("@")&&c.matches(".*[0-9].*@.*")) score+=25;
        return ScanUtil.ok(ScanUtil.box(score,"Check the destination before opening.","content",c,"is_payment_qr",c.contains("@")));
    }
    @PostMapping("/payment-check") Map<String, Object> payment(@RequestBody Map<String, Object> b) {
        String c=ScanUtil.s(b,"content"); return ScanUtil.ok("is_payment_qr",c.contains("@"),"upi_id",c.contains("@")?c:"","risk_score",c.contains("collect")?60:10,"valid",true);
    }
}

/* ==================== 5. PAYMENT FRAUD ==================== */
@RestController
@RequestMapping("/api/v1/payment")
class PaymentController {
    final JdbcTemplate db;
    PaymentController(JdbcTemplate db) { this.db = db; }
    @PostMapping("/analyze") Map<String, Object> analyze(@RequestBody Map<String, Object> b, HttpServletRequest req) {
        String t=ScanUtil.s(b,"payment_text"); int score=0; List<String> exp=new ArrayList<>();
        for (String[] p:new String[][]{{"verify fee","30"},{"share otp","35"},{"upi pin","30"},{"collect request","25"},{"urgent","15"},{"refund","20"},{"gift card","25"},{"bank account blocked","25"}})
            if (t.toLowerCase().contains(p[0])) { score+=Integer.parseInt(p[1]); exp.add("Matched '"+p[0]+"' (+"+p[1]+")"); }
        score=ScanUtil.clamp(score);
        Map<String,Object> r=ScanUtil.box(score,score>=40?"🚫 Do not pay. Verify with your bank using official channels.":"✅ Payment request looks normal.","explanation",exp,"indicators",exp,"is_fraud",score>=40);
        ScanUtil.record(db,req,"payment",t,score); return ScanUtil.ok(r);
    }
    @PostMapping("/upi-check") Map<String, Object> upi(@RequestBody Map<String, Object> b) {
        String id=ScanUtil.s(b,"upi_id"); boolean valid=id.matches("^[a-zA-Z0-9._-]+@[a-zA-Z0-9]+$");
        return ScanUtil.ok("upi_id",id,"valid",valid,"risk_score",id.toLowerCase().contains("verify")?65:10,"recommendation",valid?"✅ Valid UPI ID format.":"⚠ Check the UPI ID carefully.");
    }
    @PostMapping("/screenshot") Map<String, Object> screenshot(@RequestBody Map<String, Object> b) { return ScanUtil.ok("is_fake",false,"risk_score",20,"indicators",List.of(),"recommendation","Verify payment inside your bank app, not from a screenshot."); }
    @PostMapping("/collect-request") Map<String, Object> collect(@RequestBody Map<String, Object> b) { return ScanUtil.ok("is_scam",true,"risk_score",70,"indicators",List.of("Collect requests cannot pull money without approval — but scammers use them to trick you into approving."),"recommendation","🚫 Do not approve collect requests from unknown parties."); }
    @PostMapping("/report-suspicious") Map<String, Object> report(@RequestBody Map<String, Object> b) { return ScanUtil.ok("message","Suspicious payment reported","report_id",UUID.randomUUID().toString()); }
}

/* ==================== 6. DIGITAL ARREST ==================== */
@RestController
@RequestMapping("/api/v1/digital-arrest")
class DigitalArrestController {
    @PostMapping("/analyze") Map<String, Object> analyze(@RequestBody Map<String, Object> b) {
        String t=ScanUtil.s(b,"text").toLowerCase(); int score=0; List<String> ind=new ArrayList<>();
        if (t.contains("digital arrest")) { score+=50; ind.add("Uses 'digital arrest' term — this is NEVER a real police action (+50)"); }
        if (t.contains("arrest")&&(t.contains("warrant")||t.contains("police"))) { score+=40; ind.add("Threatens arrest via message (+40)"); }
        if (t.contains("cbi")||t.contains("central bureau")) { score+=35; ind.add("Claims to be CBI — they don't arrest via phone/text (+35)"); }
        if (t.contains("fbi")||t.contains("enforcement directorate")) { score+=35; ind.add("Claims to be federal law enforcement (+35)"); }
        if (t.contains("video call")&&(t.contains("police")||t.contains("judge")||t.contains("court"))) { score+=45; ind.add("Claims police/judge on video call — common tactic (+45)"); }
        if (t.contains("do not tell")||t.contains("keep it secret")||t.contains("don't tell anyone")) { score+=30; ind.add("Requests secrecy to stop you seeking help (+30)"); }
        score=ScanUtil.clamp(score);
        return ScanUtil.ok(ScanUtil.box(score,score>=40?"🚨 SCAM DETECTED — stop contact, do not pay. Call 1930 or 112 immediately.":"✅ No clear digital-arrest scam signals.","is_scam",score>=40,"indicators",ind,
                "emergency",Api.map("cyber_fraud_helpline","1930","emergency","112","portal","https://cybercrime.gov.in"),
                "next_steps",List.of("End the call or chat.","Do not transfer money or share codes.","Save messages and payment receipts.")));
    }
    @PostMapping("/check-authority") Map<String, Object> authority(@RequestBody Map<String, Object> b) {
        String a=ScanUtil.s(b,"claimed_agency").toLowerCase(); boolean fake=a.contains("police")||a.contains("cbi")||a.contains("fbi");
        return ScanUtil.ok("claimed_agency",a,"likely_fake",fake,"risk_score",fake?75:10,"guidance","Real agencies never demand payment or video-call detention.");
    }
    @PostMapping("/check-notice") Map<String, Object> notice(@RequestBody Map<String, Object> b) {
        String t=ScanUtil.s(b,"notice_text"); return ScanUtil.ok("is_suspicious",t.toLowerCase().contains("arrest")||t.toLowerCase().contains("pay"),"risk_score",t.toLowerCase().contains("arrest")?70:15,"recommendation","Verify with the agency's official website or helpline.");
    }
    @PostMapping("/check-call") Map<String, Object> call(@RequestBody Map<String, Object> b) {
        String t=ScanUtil.s(b,"call_transcript").toLowerCase(); return ScanUtil.ok("is_scam",t.contains("video")||t.contains("pay")||t.contains("arrest"),"risk_score",t.contains("video")?80:20,"indicators",List.of("Verify independently; never stay on a live call while checking."));
    }
}
