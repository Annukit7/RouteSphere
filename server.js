const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const app = express();
app.use(express.json({ limit: '1mb' }));
const PORT = process.env.PORT || 4100;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'routesphere.json');
const SECRET = process.env.JWT_SECRET || 'local-demo-secret-change-before-deploy';
fs.mkdirSync(DATA_DIR, { recursive: true });

const now = () => new Date().toISOString();
const id = (prefix='RS') => `${prefix}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
const hash = (password, salt=crypto.randomBytes(16).toString('hex')) => {
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
};
const verify = (password, stored) => {
  const [salt, key] = String(stored || '').split(':');
  if (!salt || !key) return false;
  const actual = crypto.scryptSync(password, salt, 64);
  return crypto.timingSafeEqual(actual, Buffer.from(key, 'hex'));
};
function initialData() {
  const users = [
    ['admin@routesphere.demo','Admin Demo','admin'],
    ['dispatcher@routesphere.demo','Alex Morgan','dispatcher'],
    ['driver@routesphere.demo','Jordan Lee','driver'],
    ['warehouse@routesphere.demo','Taylor Smith','warehouse'],
    ['customer@routesphere.demo','Casey Brown','customer']
  ].map(([email,name,role]) => ({ id:id('USR'), email, name, role, passwordHash:hash('Demo@123'), createdAt:now() }));
  const shipments = [
    {id:'SHP-1042',customer:'Aarav Traders',origin:'Patna, Bihar',destination:'Muzaffarpur, Bihar',status:'In Transit',driver:'Jordan Lee',vehicle:'BR01AB1234',eta:'Today, 5:30 PM',progress:68,lat:25.60,lng:85.13,createdAt:now()},
    {id:'SHP-1043',customer:'Northstar Retail',origin:'Delhi, Delhi',destination:'Patna, Bihar',status:'Dispatched',driver:'Ravi Kumar',vehicle:'DL01CD5678',eta:'Tomorrow, 10:00 AM',progress:32,lat:27.1,lng:80.8,createdAt:now()},
    {id:'SHP-1044',customer:'Green Basket',origin:'Gaya, Bihar',destination:'Darbhanga, Bihar',status:'Delivered',driver:'Jordan Lee',vehicle:'BR01AB1234',eta:'Delivered 11:42 AM',progress:100,lat:24.79,lng:85.0,createdAt:now()},
    {id:'SHP-1045',customer:'Metro Supplies',origin:'Ranchi, Jharkhand',destination:'Patna, Bihar',status:'Pending',driver:'Unassigned',vehicle:'Unassigned',eta:'Awaiting dispatch',progress:0,lat:23.3,lng:85.3,createdAt:now()}
  ];
  return {
    users, shipments,
    vehicles:[
      {id:'VEH-001',plate:'BR01AB1234',type:'Heavy Truck',driver:'Jordan Lee',status:'On Route',capacity:'12 tons'},
      {id:'VEH-002',plate:'DL01CD5678',type:'Container',driver:'Ravi Kumar',status:'Available',capacity:'18 tons'},
      {id:'VEH-003',plate:'BR05EF9012',type:'Delivery Van',driver:'Unassigned',status:'Maintenance',capacity:'2 tons'}
    ],
    notifications:[
      {id:id('NTF'),title:'Shipment SHP-1042 is in transit',detail:'GPS position updated recently.',time:now(),read:false},
      {id:id('NTF'),title:'New shipment awaiting dispatch',detail:'SHP-1045 needs a driver assignment.',time:now(),read:false}
    ],
    gpsEvents:[], audits:[]
  };
}
let db;
try { db = fs.existsSync(DB_FILE) ? JSON.parse(fs.readFileSync(DB_FILE,'utf8')) : initialData(); }
catch { db = initialData(); }
function save(){ const tmp=DB_FILE+'.tmp'; fs.writeFileSync(tmp, JSON.stringify(db,null,2)); fs.renameSync(tmp,DB_FILE); }
if (!fs.existsSync(DB_FILE)) save();

function tokenFor(user) {
  const payload = Buffer.from(JSON.stringify({sub:user.id, exp:Date.now()+1000*60*60*24*7})).toString('base64url');
  const sig = crypto.createHmac('sha256',SECRET).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}
function auth(req,res,next) {
  const token=(req.headers.authorization||'').replace(/^Bearer\s+/i,'');
  if(!token) return res.status(401).json({error:'Sign in required'});
  const [payload,sig]=token.split('.');
  const expected=crypto.createHmac('sha256',SECRET).update(payload||'').digest();
  let actual; try { actual=Buffer.from(sig||'','base64url'); } catch {}
  if(!actual || actual.length!==expected.length || !crypto.timingSafeEqual(actual,expected)) return res.status(401).json({error:'Invalid session'});
  let decoded; try { decoded=JSON.parse(Buffer.from(payload,'base64url').toString()); } catch { return res.status(401).json({error:'Invalid session'}); }
  if(decoded.exp<Date.now()) return res.status(401).json({error:'Session expired'});
  const user=db.users.find(u=>u.id===decoded.sub);
  if(!user) return res.status(401).json({error:'Account not found'});
  req.user=user; next();
}
const safeUser = u => ({id:u.id,email:u.email,name:u.name,role:u.role,createdAt:u.createdAt});
const allow = (...roles) => (req,res,next) => roles.includes(req.user.role) ? next() : res.status(403).json({error:'You do not have permission for this action'});
function audit(user,action,entity){ db.audits.unshift({id:id('AUD'),user:user.email,action,entity,time:now()}); db.audits=db.audits.slice(0,100); save(); }

app.get('/api/health',(req,res)=>res.json({status:'ok',service:'routesphere',time:now()}));
app.post('/api/auth/signup',(req,res)=>{
  const {name,email,password}=req.body||{};
  if(!name||!email||!password||String(password).length<8) return res.status(400).json({error:'Name, email and password (8+ characters) are required'});
  const normalized=String(email).trim().toLowerCase();
  if(db.users.some(u=>u.email===normalized)) return res.status(409).json({error:'An account with this email already exists'});
  const user={id:id('USR'),name:String(name).trim(),email:normalized,role:'customer',passwordHash:hash(String(password)),createdAt:now()};
  db.users.push(user); save(); res.status(201).json({token:tokenFor(user),user:safeUser(user)});
});
app.post('/api/auth/login',(req,res)=>{
  const {email,password}=req.body||{};
  const user=db.users.find(u=>u.email===String(email||'').trim().toLowerCase());
  if(!user||!verify(String(password||''),user.passwordHash)) return res.status(401).json({error:'Incorrect email or password'});
  res.json({token:tokenFor(user),user:safeUser(user)});
});
app.get('/api/me',auth,(req,res)=>res.json({user:safeUser(req.user)}));
app.post('/api/auth/logout',auth,(req,res)=>res.json({ok:true}));

app.get('/api/dashboard',auth,(req,res)=>{
  const s=db.shipments;
  res.json({stats:[
    {label:'Total shipments',value:s.length,change:'+12.8%',icon:'▣'},
    {label:'In transit',value:s.filter(x=>['In Transit','Dispatched'].includes(x.status)).length,change:'Live',icon:'➤'},
    {label:'Delivered',value:s.filter(x=>x.status==='Delivered').length,change:'+8.2%',icon:'✓'},
    {label:'Active vehicles',value:db.vehicles.filter(x=>x.status!=='Maintenance').length,change:'Fleet',icon:'▰'}
  ],shipments:s.slice(0,6),vehicles:db.vehicles,notifications:db.notifications.slice(0,5)});
});
app.get('/api/shipments',auth,(req,res)=>{
  let rows=db.shipments;
  if(req.user.role==='customer') rows=rows.filter(s=>s.customer.toLowerCase().includes(req.user.name.toLowerCase())||s.customer.toLowerCase().includes('aarav'));
  if(req.user.role==='driver') rows=rows.filter(s=>s.driver===req.user.name);
  res.json(rows);
});
app.post('/api/shipments',auth,allow('admin','dispatcher','warehouse'),(req,res)=>{
  const {customer,origin,destination}=req.body||{};
  if(!customer||!origin||!destination) return res.status(400).json({error:'Customer, origin and destination are required'});
  const shipment={id:id('SHP'),customer,origin,destination,status:'Pending',driver:'Unassigned',vehicle:'Unassigned',eta:'Awaiting dispatch',progress:0,lat:25.6,lng:85.1,createdAt:now()};
  db.shipments.unshift(shipment); db.notifications.unshift({id:id('NTF'),title:`New shipment ${shipment.id} created`,detail:`${origin} → ${destination}`,time:now(),read:false}); save(); audit(req.user,'created shipment',shipment.id);
  res.status(201).json(shipment);
});
app.patch('/api/shipments/:id',auth,allow('admin','dispatcher','driver','warehouse'),(req,res)=>{
  const shipment=db.shipments.find(s=>s.id===req.params.id);
  if(!shipment) return res.status(404).json({error:'Shipment not found'});
  const {status,driver,vehicle,eta}=req.body||{};
  const valid=['Pending','Dispatched','In Transit','Delivered','Delayed','Cancelled'];
  if(status&&!valid.includes(status)) return res.status(400).json({error:'Invalid shipment status'});
  if(status) { shipment.status=status; shipment.progress=status==='Delivered'?100:status==='In Transit'?68:status==='Dispatched'?32:shipment.progress; }
  if(driver) shipment.driver=driver; if(vehicle) shipment.vehicle=vehicle; if(eta) shipment.eta=eta;
  save(); audit(req.user,'updated shipment',shipment.id); res.json(shipment);
});
app.get('/api/fleet',auth,(req,res)=>res.json(db.vehicles));
app.post('/api/fleet',auth,allow('admin','dispatcher'),(req,res)=>{
  const {plate,type,capacity}=req.body||{};
  if(!plate||!type) return res.status(400).json({error:'Plate and vehicle type are required'});
  if(db.vehicles.some(v=>v.plate.toLowerCase()===plate.toLowerCase())) return res.status(409).json({error:'Vehicle already exists'});
  const v={id:id('VEH'),plate,type,capacity:capacity||'Not set',driver:'Unassigned',status:'Available'};
  db.vehicles.push(v); save(); res.status(201).json(v);
});
app.get('/api/users',auth,allow('admin'),(req,res)=>res.json(db.users.map(safeUser)));
app.patch('/api/users/:id/role',auth,allow('admin'),(req,res)=>{
  const user=db.users.find(u=>u.id===req.params.id);
  const roles=['admin','dispatcher','driver','warehouse','customer'];
  if(!user||!roles.includes(req.body.role)) return res.status(400).json({error:'User or role is invalid'});
  if(user.id===req.user.id && req.body.role!=='admin') return res.status(400).json({error:'You cannot remove your own admin role'});
  user.role=req.body.role; save(); audit(req.user,'changed user role',user.email); res.json(safeUser(user));
});
app.get('/api/notifications',auth,(req,res)=>res.json(db.notifications));
app.post('/api/notifications/read',auth,(req,res)=>{ db.notifications.forEach(n=>n.read=true); save(); res.json({ok:true}); });
app.post('/api/tracking/:id/ping',auth,(req,res)=>{
  const s=db.shipments.find(x=>x.id===req.params.id);
  if(!s) return res.status(404).json({error:'Shipment not found'});
  s.lat=Number((s.lat+(Math.random()-.5)*.18).toFixed(5)); s.lng=Number((s.lng+(Math.random()-.5)*.18).toFixed(5));
  s.progress=Math.min(96,Math.max(5,s.progress+Math.floor(Math.random()*5)));
  const event={id:id('GPS'),shipmentId:s.id,lat:s.lat,lng:s.lng,time:now(),source:'SIMULATED'};
  db.gpsEvents.unshift(event); db.gpsEvents=db.gpsEvents.slice(0,500); save();
  res.json({shipment:s,event,notice:'Simulated GPS position recorded'});
});
app.get('/api/analytics',auth,allow('admin','dispatcher'),(req,res)=>{
  const statuses=['Pending','Dispatched','In Transit','Delivered','Delayed','Cancelled'];
  res.json({byStatus:statuses.map(status=>({label:status,value:db.shipments.filter(s=>s.status===status).length})),fleet:db.vehicles.map(v=>({label:v.type,value:1})),recent:db.audits.slice(0,8)});
});
app.post('/api/assistant',auth,(req,res)=>{
  const q=String(req.body.message||'').toLowerCase();
  let answer='I can help with shipment status, fleet availability, delayed deliveries, dispatch planning and RouteSphere workflows.';
  if(q.includes('delay')) { const delayed=db.shipments.filter(s=>s.status==='Delayed'); answer=`There are ${delayed.length} shipments explicitly marked delayed. Review their latest tracking events and contact the assigned drivers.`; }
  else if(q.includes('fleet')||q.includes('vehicle')) { const available=db.vehicles.filter(v=>v.status==='Available').length; answer=`There are ${db.vehicles.length} vehicles in the fleet, with ${available} currently available and ${db.vehicles.filter(v=>v.status==='Maintenance').length} in maintenance.`; }
  else if(q.includes('shipment')||q.includes('track')) { answer=`There are ${db.shipments.length} demo shipments. ${db.shipments.filter(s=>s.status==='In Transit').length} are in transit and ${db.shipments.filter(s=>s.status==='Delivered').length} are delivered. Open Shipments and select a tracking ID for details.`; }
  else if(q.includes('dispatch')) { answer='Dispatch checklist: verify shipment details, select an available vehicle, assign a driver, confirm capacity and delivery window, then set the shipment to Dispatched.'; }
  res.json({answer,source:'RouteSphere demo records',generatedAt:now()});
});
app.get('/api/developer',auth,(req,res)=>res.json({name:'Ankit Kumar',title:'Full Stack Developer',degree:'B.Tech – Computer Science & Engineering (AI & ML)',skills:['React','TypeScript','Node.js','Express','MongoDB','PostgreSQL','Python','Docker','Git','REST APIs'],github:'https://github.com/Annukit7',linkedin:'https://www.linkedin.com/in/ankit-kumar-649815269',portfolioProjects:['Tayana','EduSphere','FinCore','MediCore','MarketSphere','EnterpriseX','AgentSphere','ClientSphere']}));
app.use(express.static(path.join(__dirname,'public')));
app.get('*',(req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));
app.listen(PORT,()=>console.log(`RouteSphere running at http://localhost:${PORT}`));
