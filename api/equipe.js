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
  const stores=db.collection('lojas'),events=db.collection('envios')
  const shop=req.headers['x-loja']??'0254'
  if(typeof shop!=='string'||!/^\d{4}$/.test(shop)||shop==='0000')return fail(400,'Loja inválida.')
  const root=shop==='0254',scope=id=>root?id:id+':'+shop
  const unit=root?{name:'Boulevard Shopping Bauru'}:await stores.findOne({_id:shop})
  const access=req.headers['x-vinculo']
  const entering=req.method==='POST'&&body.action==='managerLogin'
  if(!root&&!entering&&(!unit||typeof access!=='string'||!match(digest(access).toString('hex'),unit.key))){
   if(!unit||typeof access!=='string'||access.length!==64||!await sessions.findOne({_id:'device:'+digest(access).toString('hex'),shop,key:unit.key,expires:{$gt:new Date()}}))return fail(403,'Código de loja ou de vínculo inválido.')
  }
  const local254=root&&(entering||!!(sessionId&&await sessions.findOne({_id:sessionId,shop,local254:true})))
  const master=root&&!local254
  const teamId=scope('equipe'),fleetId=scope('impressoras')
  const authCol=root?col:stores,authId=root?(local254?'manager0254':'admin'):shop
  let auth=root?await col.findOne({_id:authId}):unit
  const now=Date.now()
  const dayOf=t=>new Date(t-10800000).toISOString().slice(0,10)
  const ipTag=digest(String(req.headers['x-vercel-forwarded-for']||req.socket?.remoteAddress||'local').split(',')[0]).toString('hex')
  if(req.method==='POST'&&body.action==='sent'){
   if(!int(body.q,1,20)||typeof body.id!=='string'||!/^\w{32}$/.test(body.id))return fail(400,'Envio inválido.')
   const bucket=await sessions.findOneAndUpdate({_id:'print:'+ipTag+':'+Math.floor(now/60000)},{$inc:{count:1},$set:{expires:new Date(now+120000)}},{upsert:true,returnDocument:'after'})
   if(bucket.count>240)return fail(429,'Limite de registros por minuto.')
   const day=dayOf(now)
   await events.updateOne({_id:shop+':'+body.id},{$setOnInsert:{shop,day,q:body.q}},{upsert:true})
   return res.status(200).json({ok:true})
  }

  const initial=pin(IMPRIFAST_ADMIN_PIN)?IMPRIFAST_ADMIN_PIN:pin(IMPRIFAST_ADMIN_KEY)?IMPRIFAST_ADMIN_KEY:null
  const setup=!auth&&!initial

  if(req.method==='POST'&&body.action==='logout'){
   if(sessionId)await sessions.deleteOne({_id:sessionId})
   return res.status(200).json({ok:true})
  }
  if(entering||(req.method==='POST'&&body.action==='login')){
   if(!pin(body.pin))return fail(400,'Informe os seis dígitos.')
   if(!entering&&setup&&!(IMPRIFAST_ADMIN_KEY?.length>=32))return fail(503,'Configure IMPRIFAST_ADMIN_PIN na Vercel.')
   const bucket=Math.floor(now/600000)
   const ip=String(req.headers['x-vercel-forwarded-for']||req.socket?.remoteAddress||'local').split(',')[0]
   await sessions.createIndex({expires:1},{expireAfterSeconds:0})
   const limits=[digest(ip).toString("hex"),"global"]
   for(const [name,max] of [[limits[0],6],[limits[1],60]]){
    const counter=await sessions.findOneAndUpdate({_id:'limit-'+name+'-'+bucket},{$inc:{count:1},$set:{expires:new Date(now+1200000)}},{upsert:true,returnDocument:'after'})
    if(counter.count>max)return fail(429,'Muitas tentativas. Tente novamente em 10 minutos.')
   }
   if(entering&&!auth)return fail(401,'Loja ou PIN incorreto.')
   const ok=auth?match((await derive(body.pin,auth.salt,32)).toString('hex'),auth.hash):initial?timingSafeEqual(digest(body.pin),digest(initial)):typeof body.bootstrap==='string'&&match(body.bootstrap,IMPRIFAST_ADMIN_KEY)
   if(!ok)return fail(401,'Credencial incorreta.')
   await sessions.updateMany({_id:{$in:limits.map(n=>'limit-'+n+'-'+bucket)},count:{$gt:0}},{$inc:{count:-1}})
   if(!auth){
    auth=await credential(body.pin)
    await col.insertOne(auth)
   }
   const value=random()
   await sessions.insertOne({_id:digest(value).toString('hex'),shop,local254,epoch:auth.epoch,expires:new Date(now+300000)})
   let device
   if(entering&&!root){
    device=random()
    await sessions.insertOne({_id:'device:'+digest(device).toString('hex'),shop,key:unit.key,expires:new Date(now+90*86400000)})
   }
   return res.status(200).json({token:value,device,role:master?'master':'manager',store:unit.name})
  }
  if(sessionId||req.method!=='GET'){
   if(!auth||!sessionId)return fail(401,'Entre na área administrativa.')
   const valid=await sessions.updateOne({_id:sessionId,shop,epoch:auth.epoch,expires:{$gt:new Date(now)}},{$set:{expires:new Date(now+300000)}})
   if(!valid.matchedCount)return fail(401,'Sessão encerrada. Entre novamente.')
  }
  if(req.method==='POST'&&['regional','newShop','rotate','resetManager','supportAdd'].includes(body.action)){
   if(!master)return fail(403,'Somente o administrador regional.')
   if(body.action==='regional'){
    const days=[1,7,30].includes(body.days)?body.days:1
    const since=dayOf(now-(days-1)*86400000)
    const shops=[{_id:'0254',name:unit.name},...await stores.find({},{projection:{_id:1,name:1}}).toArray()]
    const counts=await events.aggregate([{$match:{day:{$gte:since}}},{$group:{_id:'$shop',labels:{$sum:'$q'},jobs:{$sum:1}}}]).toArray()
    const totals=new Map(counts.map(x=>[x._id,x]))
    const previous=await events.aggregate([{$match:{day:{$gte:dayOf(now-(2*days-1)*86400000),$lt:since}}},{$group:{_id:'$shop',labels:{$sum:'$q'}}}]).toArray()
    const prior=new Map(previous.map(x=>[x._id,x.labels]))
    const rows=shops.map(({_id:code,name})=>({code,name,previous:prior.get(code)||0,labels:totals.get(code)?.labels||0,jobs:totals.get(code)?.jobs||0}))
    rows.sort((a,b)=>b.labels-a.labels||a.code.localeCompare(b.code))
    return res.status(200).json({rows,since})
   }
   const {code,name}=body
   if(body.action==='supportAdd'){
    if(typeof code!=='string'||!/^\d{4}$/.test(code)||!(code==='0254'||await stores.findOne({_id:code})))return fail(404,'Loja inválida.')
    if(!Array.isArray(body.rows)||!int(body.rows.length,1,100))return fail(400,'Informe até 100 vendedores.')
    const _id=code==='0254'?'equipe':'equipe:'+code
    const d=await col.findOne({_id})||{version:0,people:[],limit:20,model:{x:170,y:30,sizes:[40,31,67,3]}}
    let patch
    try{patch=clean({...d,people:d.people.concat(body.rows.map(({n,v,avatar})=>({n,v,avatar})))})}catch{return fail(400,'Confira as matrículas duplicadas, o nome e o limite de 500 vendedores.')}
    const save=await col.updateOne({_id,version:d.version},{$set:patch},{upsert:!d.version})
    if(!save.matchedCount&&!save.upsertedCount)return fail(409,'A equipe mudou. Tente novamente.')
    return res.status(200).json({ok:true})
   }
   if(typeof code!=='string'||!/^\d{4}$/.test(code)||(code==='0000'||code==='0254'&&body.action!=='resetManager'))return fail(400,'Use um código novo de quatro dígitos.')
   const secret=randomBytes(12).toString('hex')
   const key=digest(secret).toString('hex')
   if(body.action==='rotate'){
    const r=await stores.updateOne({_id:code},{$set:{key,epoch:random()}})
    if(!r.matchedCount)return fail(404,'Loja não encontrada.')
    return res.status(200).json({secret})
   }
   let manager=body.generate===true?null:body.manager
   const auto=body.generate===true
   if(auto){
    if(body.action==='newShop'&&await stores.findOne({_id:code}))return fail(409,'Loja já cadastrada.')
    for(let i=0;i<12;i++){
     const candidate=String(require('node:crypto').randomInt(100000,1000000))
     if(match((await derive(candidate,auth.salt,32)).toString('hex'),auth.hash))continue
     const id=require('node:crypto').createHmac('sha256',MONGODB_URI).update('manager:'+candidate).digest('hex')
     try{await db.collection('pins_emitidos').insertOne({_id:id});manager=candidate;break}catch(e){if(e.code!==11000)throw e}
    }
    if(!manager)return fail(503,'Tente gerar o PIN novamente.')
   }
   if(!pin(manager)||match((await derive(manager,auth.salt,32)).toString('hex'),auth.hash))return fail(400,'Escolha um PIN local diferente do regional.')
   const {salt,hash,epoch}=await credential(manager)
   if(body.action==='resetManager'){
    const r=code==='0254'?await col.updateOne({_id:'manager0254'},{$set:{salt,hash,epoch}},{upsert:true}):await stores.updateOne({_id:code},{$set:{salt,hash,epoch}})
    if(!r.matchedCount&&!r.upsertedCount)return fail(404,'Loja não encontrada.')
    return res.status(200).json({ok:true,manager:auto?manager:undefined})
   }
   if(typeof name!=='string'||name.trim().length<2||name.length>54||/[<>]/.test(name))return fail(400,'Revise o nome da loja.')
   await stores.insertOne({_id:code,name:name.trim(),salt,hash,epoch,key})
   return res.status(201).json({secret,manager:auto?manager:undefined})
  }
  if(req.method==='POST'&&body.action==='printers'){
   const {devices,rev}=body
   if(!int(rev,0,2147483646)||!Array.isArray(devices)||devices.length<(root?2:1)||devices.length>30)return fail(400,'Revise a lista.')
   const names=new Set(),serials=new Set(),rows=[]
   for(const item of devices){
    const {name,sn,off}=item||{}
    if(typeof name!=='string'||!/^\p{L}[\p{L}\d ._-]{0,23}$/u.test(name)||name!==name.trim()||names.has(name.toUpperCase())||typeof sn!=='string'||(!sn?!root||rows.length!==0:!/^[-A-Z0-9]{4,32}$/.test(sn))||serials.has(sn)||typeof off!=='boolean')return fail(400,'Confira nomes e seriais. Não use duplicados.')
    names.add(name.toUpperCase());serials.add(sn);rows.push({name,sn,off})
   }
   const fleet={rev:rev+1,devices:rows}
   const result=await col.updateOne({_id:fleetId,rev},{$set:fleet},{upsert:rev===0})
   if(!result.matchedCount&&!result.upsertedCount)return fail(409,'Cadastro alterado. Abra novamente.')
   return res.status(200).json({fleet})
  }
  if(req.method==='POST'){
   if(body.action==='renew')return res.status(200).json({ok:true})
   if(body.action!=='change'||!pin(body.next)||!pin(body.pin))return fail(400,'Confira os seis dígitos.')
   if(!match((await derive(body.pin,auth.salt,32)).toString('hex'),auth.hash))return fail(401,'PIN incorreto.')
   const {salt,hash,epoch}=await credential(body.next)
   const change=await authCol.updateOne({_id:authId,epoch:auth.epoch},{$set:{salt,hash,epoch}})
   if(!change.matchedCount)return fail(409,'Entre novamente.')
   return res.status(200).json({ok:true})
  }
  const _id=teamId
  if(req.method==='GET'){
   const fleet=await col.findOne({_id:fleetId},{projection:{_id:0,devices:1,rev:1}})||{rev:0,devices:!root?[]:[{name:'Zebra 1',sn:'',off:false},{name:'Zebra 2',sn:'XXRBN244200044',off:false}]}
   const d=await col.findOne({_id},{projection:{version:1,people:1,model:1,limit:1}})
   if(!d)return res.status(200).json({store:unit.name,version:0,people:[],fleet,setup})
   const people=d.people.filter(p=>sessionId||!p.off).map(({n,v,avatar=0,off=false})=>({n,v,avatar,off}))
   return res.status(200).json({store:unit.name,version:d.version,people,model:d.model,limit:d.limit,fleet,setup})
  }
  let next
  try{next=clean(body)}catch{return fail(400,'Revise os cadastros e o modelo.')}
  const result=await col.updateOne({_id,version:next.version-1},{$set:next},{upsert:next.version===1})
  if(!result.matchedCount&&!result.upsertedCount)return fail(409,'A equipe mudou. Atualize antes de editar.')
  return res.status(200).json({version:next.version})
 }catch(e){return e.code===11000?fail(409,'Dados alterados em outro aparelho. Atualize antes de continuar.'):fail(503,'Serviço indisponível.')}
}
