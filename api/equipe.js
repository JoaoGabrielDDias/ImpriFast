const {MongoClient}=require('mongodb')
const {timingSafeEqual,createHash}=require('node:crypto')
let connection
const digest=s=>createHash('sha256').update(s).digest()
const match=(a,b)=>typeof b==='string'&&b.length>=32&&timingSafeEqual(digest(a),digest(b))
const int=(n,min,max)=>Number.isInteger(n)&&n>=min&&n<=max
function clean(body){
 const {people,limit,model,version}=body
 if(!int(version,0,2147483646)||!Array.isArray(people)||!int(people.length,0,500)||!int(limit,1,20))throw Error()
 if(!int(model.x,150,680)||model.x%5||!int(model.y,0,120)||!Array.isArray(model.sizes)||model.sizes.length!==4||!model.sizes.every((n,i)=>int(n,[22,18,32,2][i],[48,36,84,3][i])))throw Error()
 const seen=new Set()
 const rows=people.map(({n,v,avatar=0,off=false})=>{
  if(typeof n!=='string'||!/^\p{L}[\p{L} .’'-]{0,23}$/u.test(n)||typeof v!=='string'||!/^\d{1,14}$/.test(v)||seen.has(v)||!int(avatar,0,7)||typeof off!=='boolean')throw Error()
  seen.add(v)
  return {n,v,avatar,off}
 })
 return {people:rows,model:{x:model.x,y:model.y,sizes:model.sizes},limit,version:version+1,updatedAt:new Date()}
}
const {randomBytes,scrypt}=require('node:crypto')
const derive=require('node:util').promisify(scrypt)
const random=()=>randomBytes(32).toString('hex')
const pin=v=>typeof v==='string'&&/^\d{6}$/.test(v)
async function credential(value){
 const salt=random()
 return {_id:'admin',salt,hash:(await derive(value,salt,32)).toString('hex'),epoch:random()}
}
module.exports=async(req,res)=>{
 res.setHeader('Cache-Control','private, no-store')
 const fail=(status,error)=>res.status(status).json({error})
 const {MONGODB_URI,IMPRIFAST_ADMIN_KEY,IMPRIFAST_ADMIN_PIN}=process.env
 if(!['GET','POST','PUT'].includes(req.method))return fail(405,'Método inválido.')
 if(!MONGODB_URI)return fail(503,'Serviço indisponível.')
 const token=req.headers.authorization?.match(/^Bearer ([a-f0-9]{64})$/)?.[1]
 const body=req.body||{}
 const sessionId=token?digest(token).toString('hex'):null
 try{
  if(!connection)connection=new MongoClient(MONGODB_URI,{maxPoolSize:4,serverSelectionTimeoutMS:5000}).connect().catch(e=>{connection=null;throw e})
  const db=(await connection).db('imprifast'),col=db.collection('configuracoes'),sessions=db.collection('sessoes')
  let auth=await col.findOne({_id:'admin'})
  const initial=pin(IMPRIFAST_ADMIN_PIN)?IMPRIFAST_ADMIN_PIN:pin(IMPRIFAST_ADMIN_KEY)?IMPRIFAST_ADMIN_KEY:null
  const setup=!auth&&!initial
  const now=Date.now()
  if(req.method==='POST'&&body.action==='logout'){
   if(sessionId)await sessions.deleteOne({_id:sessionId})
   return res.status(200).json({ok:true})
  }
  if(req.method==='POST'&&body.action==='login'){
   if(!pin(body.pin))return fail(400,'Informe os seis dígitos.')
   if(setup&&!(IMPRIFAST_ADMIN_KEY?.length>=32))return fail(503,'Configure IMPRIFAST_ADMIN_PIN na Vercel.')
   const bucket=Math.floor(now/600000)
   const ip=String(req.headers['x-vercel-forwarded-for']||req.socket?.remoteAddress||'local').split(',')[0]
   await sessions.createIndex({expires:1},{expireAfterSeconds:0})
   for(const [name,max] of [[digest(ip).toString('hex'),6],['global',60]]){
    const counter=await sessions.findOneAndUpdate({_id:'limit-'+name+'-'+bucket},{$inc:{count:1},$set:{expires:new Date(now+1200000)}},{upsert:true,returnDocument:'after'})
    if(counter.count>max)return fail(429,'Muitas tentativas. Tente novamente em 10 minutos.')
   }
   const ok=auth?match((await derive(body.pin,auth.salt,32)).toString('hex'),auth.hash):initial?match(body.pin,initial):typeof body.bootstrap==='string'&&match(body.bootstrap,IMPRIFAST_ADMIN_KEY)
   if(!ok)return fail(401,'Credencial incorreta.')
   if(!auth){
    auth=await credential(body.pin)
    await col.insertOne(auth)
   }
   const value=random()
   await sessions.insertOne({_id:digest(value).toString('hex'),epoch:auth.epoch,expires:new Date(now+300000)})
   return res.status(200).json({token:value})
  }
  if(sessionId||req.method!=='GET'){
   if(!auth||!sessionId)return fail(401,'Entre na área administrativa.')
   const valid=await sessions.updateOne({_id:sessionId,epoch:auth.epoch,expires:{$gt:new Date(now)}},{$set:{expires:new Date(now+300000)}})
   if(!valid.matchedCount)return fail(401,'Sessão encerrada. Entre novamente.')
  }
  if(req.method==='POST'&&body.action==='printers'){
   const {devices,rev}=body
   if(!int(rev,0,2147483646)||!Array.isArray(devices)||devices.length<2||devices.length>30)return fail(400,'Revise a lista.')
   const names=new Set(),serials=new Set(),rows=[]
   for(const item of devices){
    const {name,sn,off}=item||{}
    if(typeof name!=='string'||!/^\p{L}[\p{L}\d ._-]{0,23}$/u.test(name)||name!==name.trim()||names.has(name.toUpperCase())||typeof sn!=='string'||(!sn?rows.length!==0:!/^[-A-Z0-9]{4,32}$/.test(sn))||serials.has(sn)||typeof off!=='boolean')return fail(400,'Confira nomes e seriais. Não use duplicados.')
    names.add(name.toUpperCase());serials.add(sn);rows.push({name,sn,off})
   }
   const fleet={rev:rev+1,devices:rows}
   const result=await col.updateOne({_id:'impressoras',rev},{$set:fleet},{upsert:rev===0})
   if(!result.matchedCount&&!result.upsertedCount)return fail(409,'Cadastro alterado. Abra novamente.')
   return res.status(200).json({fleet})
  }
  if(req.method==='POST'){
   if(body.action==='renew')return res.status(200).json({ok:true})
   if(body.action!=='change'||!pin(body.next)||!pin(body.pin))return fail(400,'Confira os seis dígitos.')
   if(!match((await derive(body.pin,auth.salt,32)).toString('hex'),auth.hash))return fail(401,'PIN incorreto.')
   const change=await col.replaceOne({_id:'admin',epoch:auth.epoch},await credential(body.next))
   if(!change.matchedCount)return fail(409,'Entre novamente.')
   return res.status(200).json({ok:true})
  }
  const _id='equipe'
  if(req.method==='GET'){
   const fleet=await col.findOne({_id:'impressoras'},{projection:{_id:0,devices:1,rev:1}})||{rev:0,devices:[{name:'Zebra 1',sn:'',off:false},{name:'Zebra 2',sn:'XXRBN244200044',off:false}]}
   const d=await col.findOne({_id},{projection:{version:1,people:1,model:1,limit:1}})
   if(!d)return res.status(200).json({version:0,people:[],fleet,setup})
   const people=d.people.filter(p=>sessionId||!p.off).map(({n,v,avatar=0,off=false})=>({n,v,avatar,off}))
   return res.status(200).json({version:d.version,people,model:d.model,limit:d.limit,fleet,setup})
  }
  let next
  try{next=clean(body)}catch{return fail(400,'Revise os cadastros e o modelo.')}
  const result=await col.updateOne({_id,version:next.version-1},{$set:next},{upsert:next.version===1})
  if(!result.matchedCount&&!result.upsertedCount)return fail(409,'A equipe mudou. Atualize antes de editar.')
  return res.status(200).json({version:next.version})
 }catch(e){return e.code===11000?fail(409,'Dados alterados em outro aparelho. Atualize antes de continuar.'):fail(503,'Serviço indisponível.')}
}
