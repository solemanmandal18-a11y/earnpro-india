require("dotenv").config();
const express = require("express");
const session = require("express-session");
const rateLimit = require("express-rate-limit");
const helmet = require("helmet");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const nodemailer = require("nodemailer");
const crypto = require("crypto");
const path = require("path");
const fs = require("fs");

const app = express();
const dbFile = process.env.DB_FILE || path.join(__dirname,"earnpro.sqlite");
fs.mkdirSync(path.dirname(dbFile),{recursive:true});
const db = new Database(dbFile);
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS users(
 id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL,
 password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user',
 balance REAL NOT NULL DEFAULT 0, referral_code TEXT UNIQUE,
 referred_by TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS otps(
 email TEXT PRIMARY KEY, otp_hash TEXT NOT NULL, expires_at INTEGER NOT NULL,
 attempts INTEGER NOT NULL DEFAULT 0, verified INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS tasks(
 id INTEGER PRIMARY KEY, title TEXT NOT NULL, description TEXT NOT NULL,
 reward REAL NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS task_claims(
 id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, task_id INTEGER NOT NULL,
 status TEXT NOT NULL DEFAULT 'pending', created_at TEXT DEFAULT CURRENT_TIMESTAMP,
 UNIQUE(user_id,task_id)
);
CREATE TABLE IF NOT EXISTS transactions(
 id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, type TEXT NOT NULL,
 amount REAL NOT NULL, status TEXT NOT NULL, reference TEXT,
 note TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
`);
const adminEmail = (process.env.ADMIN_EMAIL || "admin@example.com").toLowerCase();
const adminPass = process.env.ADMIN_PASSWORD || "ChangeThisStrongPassword123!";
const adminExists = db.prepare("SELECT id FROM users WHERE email=?").get(adminEmail);
if (!adminExists) {
 db.prepare("INSERT INTO users(name,email,password_hash,role,referral_code) VALUES(?,?,?,?,?)")
 .run("Site Admin",adminEmail,bcrypt.hashSync(adminPass,12),"admin","ADMIN");
 console.log("Initial admin created:", adminEmail, "Change ADMIN_PASSWORD in .env before public deployment.");
}
if (!db.prepare("SELECT id FROM tasks LIMIT 1").get()) {
 const ins = db.prepare("INSERT INTO tasks(title,description,reward) VALUES(?,?,?)");
 ins.run("Sample data-entry task","Demo task. Replace with a real, funded task and clear completion criteria.",5);
 ins.run("Sample survey task","Demo listing only. Reward claims are reviewed by admin.",2);
}
app.use(helmet({contentSecurityPolicy:false}));
app.use(express.json({limit:"20kb"}));
app.use(session({
 secret: process.env.SESSION_SECRET || "local-development-secret-change-this",
 resave:false, saveUninitialized:false,
 cookie:{ httpOnly:true, sameSite:"lax", secure:process.env.COOKIE_SECURE==="true", maxAge:1000*60*60*24 }
}));
app.use(express.static(path.join(__dirname,"public")));
app.use("/api/",rateLimit({windowMs:15*60*1000,max:120,standardHeaders:true,legacyHeaders:false}));

const transporter = process.env.SMTP_HOST ? nodemailer.createTransport({
 host:process.env.SMTP_HOST,port:Number(process.env.SMTP_PORT||587),
 secure:Number(process.env.SMTP_PORT||587)===465,
 auth:{user:process.env.SMTP_USER,pass:process.env.SMTP_PASS}
}) : null;
const makeOtp=()=>String(crypto.randomInt(100000,999999));
async function sendOtp(email,otp){
 if(transporter){
  await transporter.sendMail({from:process.env.SMTP_FROM||"EarnPro India <no-reply@example.com>",to:email,
   subject:"EarnPro India verification code",text:`Your OTP is ${otp}. It expires in 10 minutes. Do not share it.`});
 } else console.log(`[LOCAL TEST OTP] ${email}: ${otp} (configure SMTP for real email delivery)`);
}
function auth(req,res,next){if(!req.session.user)return res.status(401).json({error:"Please login"});next()}
function admin(req,res,next){if(!req.session.user||req.session.user.role!=="admin")return res.status(403).json({error:"Admin access required"});next()}
function safeUser(u){return {id:u.id,name:u.name,email:u.email,role:u.role,balance:u.balance,referral_code:u.referral_code}}
function ledger(userId,type,amount,status,reference,note){
 db.prepare("INSERT INTO transactions(user_id,type,amount,status,reference,note) VALUES(?,?,?,?,?,?)")
 .run(userId,type,amount,status,reference||null,note||null);
}
app.post("/api/auth/request-otp",async(req,res)=>{
 const email=String(req.body.email||"").trim().toLowerCase();
 if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return res.status(400).json({error:"Enter a valid email"});
 const otp=makeOtp(),hash=bcrypt.hashSync(otp,10),expires=Date.now()+10*60*1000;
 db.prepare("INSERT OR REPLACE INTO otps(email,otp_hash,expires_at,attempts,verified) VALUES(?,?,?,0,0)").run(email,hash,expires);
 try{await sendOtp(email,otp);res.json({message:"OTP sent. Check email. Local test mode prints OTP in server terminal."})}
 catch(e){res.status(500).json({error:"Could not send OTP. Check SMTP configuration."})}
});
app.post("/api/auth/verify-otp", (req,res)=>{
 const email=String(req.body.email||"").trim().toLowerCase(),otp=String(req.body.otp||"");
 const row=db.prepare("SELECT * FROM otps WHERE email=?").get(email);
 if(!row||row.expires_at<Date.now()||row.attempts>=5)return res.status(400).json({error:"OTP expired or locked. Request a new one."});
 if(!bcrypt.compareSync(otp,row.otp_hash)){db.prepare("UPDATE otps SET attempts=attempts+1 WHERE email=?").run(email);return res.status(400).json({error:"Wrong OTP"});}
 db.prepare("UPDATE otps SET verified=1 WHERE email=?").run(email);res.json({message:"Email verified"});
});
app.post("/api/auth/signup",(req,res)=>{
 const name=String(req.body.name||"").trim(),email=String(req.body.email||"").trim().toLowerCase(),password=String(req.body.password||""),otp= db.prepare("SELECT verified FROM otps WHERE email=?").get(email);
 if(name.length<2||password.length<10)return res.status(400).json({error:"Name required; password must be at least 10 characters"});
 if(!otp||otp.verified!==1)return res.status(400).json({error:"Verify email OTP first"});
 if(db.prepare("SELECT id FROM users WHERE email=?").get(email))return res.status(409).json({error:"Email already registered"});
 const ref="EP"+crypto.randomBytes(4).toString("hex").toUpperCase(),refBy=String(req.body.referral||"").trim().toUpperCase()||null;
 const info=db.prepare("INSERT INTO users(name,email,password_hash,referral_code,referred_by) VALUES(?,?,?,?,?)").run(name,email,bcrypt.hashSync(password,12),ref,refBy);
 const u=db.prepare("SELECT * FROM users WHERE id=?").get(info.lastInsertRowid);req.session.user=safeUser(u);res.json({user:req.session.user});
});
app.post("/api/auth/login",(req,res)=>{
 const email=String(req.body.email||"").trim().toLowerCase(),password=String(req.body.password||""),u=db.prepare("SELECT * FROM users WHERE email=?").get(email);
 if(!u||!bcrypt.compareSync(password,u.password_hash))return res.status(401).json({error:"Email or password incorrect"});
 req.session.user=safeUser(u);res.json({user:req.session.user});
});
app.post("/api/auth/logout",(req,res)=>req.session.destroy(()=>res.json({message:"Logged out"})));
app.get("/api/me",auth,(req,res)=>{const u=db.prepare("SELECT * FROM users WHERE id=?").get(req.session.user.id);res.json({user:safeUser(u)})});
app.get("/api/tasks",auth,(req,res)=>res.json({tasks:db.prepare("SELECT id,title,description,reward FROM tasks WHERE active=1").all()}));
app.post("/api/tasks/:id/claim",auth,(req,res)=>{
 const task=db.prepare("SELECT * FROM tasks WHERE id=? AND active=1").get(Number(req.params.id));if(!task)return res.status(404).json({error:"Task unavailable"});
 try{db.prepare("INSERT INTO task_claims(user_id,task_id) VALUES(?,?)").run(req.session.user.id,task.id);res.json({message:"Task submitted for admin review. Reward is not credited yet."})}
 catch(e){res.status(409).json({error:"You already submitted this task"})}
});
app.get("/api/wallet",auth,(req,res)=>res.json({balance:db.prepare("SELECT balance FROM users WHERE id=?").get(req.session.user.id).balance,transactions:db.prepare("SELECT type,amount,status,reference,note,created_at FROM transactions WHERE user_id=? ORDER BY id DESC LIMIT 50").all(req.session.user.id)}));
app.post("/api/deposit-request",auth,(req,res)=>{
 const amount=Number(req.body.amount),utr=String(req.body.utr||"").trim();
 if(!Number.isFinite(amount)||amount<10||amount>50000||utr.length<6)return res.status(400).json({error:"Enter amount ₹10–₹50,000 and valid transaction reference"});
 ledger(req.session.user.id,"deposit",amount,"pending",utr,"Manual UPI deposit review; not verified");res.json({message:"Deposit request submitted. Admin will review; wallet is not credited until verified."});
});
app.post("/api/withdraw-request",auth,(req,res)=>{
 const amount=Number(req.body.amount),upi=String(req.body.upi||"").trim();
 const u=db.prepare("SELECT balance FROM users WHERE id=?").get(req.session.user.id);
 if(!Number.isFinite(amount)||amount<50||amount>u.balance||!upi.includes("@"))return res.status(400).json({error:"Minimum ₹50, amount must be within balance, and enter valid UPI ID"});
 db.prepare("UPDATE users SET balance=balance-? WHERE id=?").run(amount,req.session.user.id);
 ledger(req.session.user.id,"withdrawal",amount,"pending",upi,"Withdrawal request; funds reserved pending admin review");res.json({message:"Withdrawal request submitted. This app does not send money automatically."});
});
app.get("/api/admin/overview",admin,(req,res)=>res.json({
 users:db.prepare("SELECT id,name,email,balance,created_at FROM users WHERE role='user' ORDER BY id DESC").all(),
 deposits:db.prepare("SELECT t.*,u.name,u.email FROM transactions t JOIN users u ON u.id=t.user_id WHERE t.type='deposit' AND t.status='pending' ORDER BY t.id").all(),
 withdrawals:db.prepare("SELECT t.*,u.name,u.email FROM transactions t JOIN users u ON u.id=t.user_id WHERE t.type='withdrawal' AND t.status='pending' ORDER BY t.id").all(),
 claims:db.prepare("SELECT c.*,u.name,u.email,ta.title,ta.reward FROM task_claims c JOIN users u ON u.id=c.user_id JOIN tasks ta ON ta.id=c.task_id WHERE c.status='pending' ORDER BY c.id").all(),
 tasks:db.prepare("SELECT * FROM tasks ORDER BY id DESC").all()
}));
app.post("/api/admin/transaction/:id/review",admin,(req,res)=>{
 const id=Number(req.params.id),decision=req.body.decision;
 const t=db.prepare("SELECT * FROM transactions WHERE id=? AND status='pending'").get(id);if(!t)return res.status(404).json({error:"Pending transaction not found"});
 if(!["approve","reject"].includes(decision))return res.status(400).json({error:"Invalid decision"});
 if(t.type==="deposit"&&decision==="approve"){
  // Optional, transparent promo cashback. This is a marketing bonus, not investment yield.
  const promoEnabled=process.env.PROMO_CASHBACK_ENABLED==="true";
  const promoRate=Math.max(0,Math.min(Number(process.env.PROMO_CASHBACK_RATE||0.07),0.20));
  const promoCap=Math.max(0,Number(process.env.PROMO_CASHBACK_MAX||1000));
  const cashback=promoEnabled?Math.min(Math.round(t.amount*promoRate*100)/100,promoCap):0;
  db.prepare("UPDATE users SET balance=balance+? WHERE id=?").run(t.amount+cashback,t.user_id);
  if(cashback>0) ledger(t.user_id,"promo_cashback",cashback,"approved",String(t.id),`Promotional cashback ${(promoRate*100).toFixed(0)}%; cap ₹${promoCap}. Subject to campaign terms.`);
}
 if(t.type==="withdrawal"&&decision==="reject")db.prepare("UPDATE users SET balance=balance+? WHERE id=?").run(t.amount,t.user_id);
 db.prepare("UPDATE transactions SET status=? WHERE id=?").run(decision==="approve"?"approved":"rejected",id);res.json({message:"Reviewed"});
});
// Admin-issued promotional bonus/cashback. This is not an investment return.
app.post("/api/admin/bonus",admin,(req,res)=>{
 const userId=Number(req.body.userId),amount=Number(req.body.amount),reason=String(req.body.reason||"").trim();
 const u=db.prepare("SELECT id,role FROM users WHERE id=?").get(userId);
 if(!u||u.role!=="user")return res.status(404).json({error:"User account not found"});
 if(!Number.isFinite(amount)||amount<=0||amount>10000||reason.length<3)return res.status(400).json({error:"Bonus must be ₹0.01–₹10,000 and include a reason"});
 db.prepare("UPDATE users SET balance=balance+? WHERE id=?").run(amount,userId);
 ledger(userId,"promo_bonus",amount,"approved",`ADMIN-${Date.now()}`,reason);
 res.json({message:`₹${amount.toFixed(2)} promotional bonus credited to user #${userId}`});
});
// Admin can refund a previously approved deposit if the user wallet has enough funds.
app.post("/api/admin/deposit/:id/refund",admin,(req,res)=>{
 const id=Number(req.params.id),reason=String(req.body.reason||"Deposit refund by admin").trim();
 const t=db.prepare("SELECT * FROM transactions WHERE id=? AND type='deposit' AND status='approved'").get(id);
 if(!t)return res.status(404).json({error:"Approved deposit not found"});
 const u=db.prepare("SELECT balance FROM users WHERE id=?").get(t.user_id);
 if(u.balance<t.amount)return res.status(400).json({error:"User wallet balance is insufficient for refund. Resolve manually; do not create a negative balance."});
 const run=db.transaction(()=>{
  db.prepare("UPDATE users SET balance=balance-? WHERE id=?").run(t.amount,t.user_id);
  db.prepare("UPDATE transactions SET status='refunded',note=note||' | Refunded by admin' WHERE id=?").run(id);
  ledger(t.user_id,"deposit_refund",-t.amount,"approved",String(id),reason);
 });run();res.json({message:`Refund recorded for ₹${t.amount.toFixed(2)}. This records wallet accounting only; no bank/UPI transfer is sent.`});
});
app.post("/api/admin/claim/:id/review",admin,(req,res)=>{
 const c=db.prepare("SELECT c.*,t.reward FROM task_claims c JOIN tasks t ON t.id=c.task_id WHERE c.id=? AND c.status='pending'").get(Number(req.params.id));
 if(!c)return res.status(404).json({error:"Claim not found"});
 const d=req.body.decision;if(!["approve","reject"].includes(d))return res.status(400).json({error:"Invalid decision"});
 if(d==="approve"){db.prepare("UPDATE users SET balance=balance+? WHERE id=?").run(c.reward,c.user_id);ledger(c.user_id,"task_reward",c.reward,"approved",String(c.id),"Admin-approved task reward")}
 db.prepare("UPDATE task_claims SET status=? WHERE id=?").run(d==="approve"?"approved":"rejected",c.id);res.json({message:"Task reviewed"});
});
app.post("/api/admin/tasks",(req,res)=>{
 if(!req.session.user||req.session.user.role!=="admin")return res.status(403).json({error:"Admin only"});
 const title=String(req.body.title||"").trim(),description=String(req.body.description||"").trim(),reward=Number(req.body.reward);
 if(title.length<3||!description||reward<0||reward>10000)return res.status(400).json({error:"Check task details and reward"});
 db.prepare("INSERT INTO tasks(title,description,reward) VALUES(?,?,?)").run(title,description,reward);res.json({message:"Task added"});
});
app.post("/api/admin/tasks/:id/toggle",admin,(req,res)=>{db.prepare("UPDATE tasks SET active=1-active WHERE id=?").run(Number(req.params.id));res.json({message:"Task status changed"})});
app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
app.listen(Number(process.env.PORT||3000),()=>console.log(`EarnPro India running on http://localhost:${process.env.PORT||3000}`));
