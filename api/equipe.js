const {MongoClient}=require('mongodb')
const {timingSafeEqual,createHash}=require('node:crypto')
let connection
const digest=s=>createHash('sha256').update(s).digest()
const match=(a,b)=>typeof b==='string'&&b.length>=32&&timingSafeEqual(digest(a),digest(b))
const int=(n,min,max)=>Number.isInteger(n)&&n>=min&&n<=max
function clean(body){
 const {people,limit,model,version}=body
 if(!int(version,0,2147483646)||!Array.isArray(people)||!int(people.length,1,500)||!int(limit,1,20))throw Error()
 if(!int(model.x,150,680)||model.x%5||!int(model.y,0,120)||!Array.isArray(model.sizes)||model.sizes.length!==4||!model.sizes.every((n,i)=>int(n,[22,18,32,2][i],[48,36,84,3][i])))throw Error()
 const seen=new Set()
 const rows=people.map(({n,v,avatar=0,off=false})=>{
  if(typeof n!=='string'||!/^\p{L}[\p{L} .’'-]{0,23}$/u.test(n)||typeof v!=='string'||!/^\d{1,14}$/.test(v)||seen.has(v)||!int(avatar,0,7)||typeof off!=='boolean')throw Error()
  seen.add(v)
  return {n,v,avatar,off}
 })
 return {people:rows,model:{x:model.x,y:model.y,sizes:model.sizes},limit,version:version+1,updatedAt:new Date()}
}
module.exports=async(req,res)=>{
 res.setHeader('Cache-Control','private, no-store')
 const fail=(status,error)=>res.status(status).json({error})
 const {MONGODB_URI,IMPRIFAST_ADMIN_KEY,IMPRIFAST_READ_KEY}=process.env
 if(!['GET','PUT'].includes(req.method))return fail(405,'Método inválido.')
 if(!MONGODB_URI||!(IMPRIFAST_ADMIN_KEY?.length>=32)||IMPRIFAST_ADMIN_KEY===IMPRIFAST_READ_KEY)return fail(503,'Configure a integração na Vercel.')
 const token=req.headers.authorization?.match(/^Bearer (\S+)$/)?.[1]||''
 const admin=match(token,IMPRIFAST_ADMIN_KEY)
 if(!admin&&!(req.method==='GET'&&match(token,IMPRIFAST_READ_KEY)))return fail(401,'Chave de acesso inválida.')
 let next
 if(req.method==='PUT'){
  try{next=clean(req.body)}catch{return fail(400,'Revise os cadastros e o modelo.')}
 }
 try{
  if(!connection)connection=new MongoClient(MONGODB_URI,{maxPoolSize:4,serverSelectionTimeoutMS:5000}).connect().catch(e=>{connection=null;throw e})
  const col=(await connection).db('imprifast').collection('configuracoes')
  const _id='equipe'
  if(req.method==='GET'){
    const doc=await col.findOne({_id},{projection:{_id:0,people:1,model:1,limit:1,version:1,updatedAt:1}})
    return res.status(200).json(doc||{version:0})
  }
  const result=await col.updateOne({_id,version:next.version-1},{$set:next},{upsert:next.version===1})
  if(!result.matchedCount&&!result.upsertedCount)throw Object.assign(Error(),{code:11000})
  return res.status(200).json({version:next.version,updatedAt:next.updatedAt})
 }catch(e){return e.code===11000?fail(409,'Versão alterada. Baixe a equipe atual antes de salvar.'):fail(503,'Banco indisponível. Verifique a conexão com o Atlas.')}
}
