const $ = selector => document.querySelector(selector)
const field = $('#pass'), enter = $('#enter'), notice = $('#error')
const info = '密码只在此浏览器中用于解密。'
const enc = new TextEncoder()
const toHex = bytes => Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2,'0')).join('')
const fromHex = hex => Uint8Array.from(hex.match(/../g), b => parseInt(b,16))
let active, session, reader, checking=false

async function get(name,cache='no-store') {
  const res = await fetch('./'+name,{cache,signal:AbortSignal.timeout?.(45000),credentials:'omit',redirect:'error'})
  if(!res.ok) throw Error('unavailable')
  return res
}
async function version(){
  const v=await (await get('version.json?t='+Date.now())).json()
  if(!/^[0-9a-f]{32}$/.test(v.salt)||![v.notes,v.media].every(x=>/^[0-9a-f]{64}$/.test(x)))throw Error('invalid')
  return v
}
async function ciphertext(hash){
  for(const mode of ['force-cache','reload']){
    const bytes=new Uint8Array(await (await get(hash+'.bin',mode)).arrayBuffer())
    if(toHex(await crypto.subtle.digest('SHA-256',bytes))===hash)return bytes
  }
  throw Error('incomplete')
}
// Only immutable ciphertext is prefetched. Keep a short-lived manifest for retries.
let pending
function prepare(){
  if(pending && Date.now()-pending.started<60000)return pending.manifest
  const entry={started:Date.now()}
  pending=entry
  entry.manifest=version().then(v=>{
    const bytes=ciphertext(v.notes)
    bytes.catch(()=>{if(pending===entry)pending=null})
    return {v,bytes}
  })
  entry.manifest.catch(()=>{if(pending===entry)pending=null})
  return entry.manifest
}
async function read(type,v,key,download){
  const bytes=await (download||ciphertext(v[type]))
  const clear=await crypto.subtle.decrypt({name:'AES-GCM',iv:bytes.slice(0,12),additionalData:enc.encode('reader-v1/'+type)},key,bytes.slice(12))
  const stream=new Blob([clear]).stream().pipeThrough(new DecompressionStream('gzip'))
  return new Response(stream).json()
}
async function load(v,key,download){
  const content=await read('notes',v,key,download)
  let files
  const loadMedia=()=>files??=read('media',v,key).catch(error=>{
    files=null
    throw error
  })
  return {content,media:content.attachments??await loadMedia(),loadMedia,version:v}
}
function lock(){
  reader?.cancelDownloads?.()
  session=null
  active=null
  document.body.replaceChildren()
  history.replaceState(null,'',location.pathname)
  location.reload()
}
async function check(){
  if(checking||!session||document.hidden)return
  checking=true
  const label=$('#reload')
  label.disabled=true
  try{
    const v=await version()
    if(v.salt!==active.version.salt)return lock()
    if(v.notes!==active.version.notes||v.media!==active.version.media){
      const fresh=await load(v,session)
      if(fresh.content.app!==active.content.app||fresh.content.layout!==active.content.layout)return lock()
      active=fresh
      reader.update(active.content,active.media,active.loadMedia)
    }
    $('#status').textContent=reader.summary()+' · 已检查'
  }catch{
    $('#status').textContent='暂时无法更新，正在显示已解锁的版本。'
  }finally{checking=false;label.disabled=false}
}
$('form').addEventListener('submit',async event=>{
  event.preventDefault()
  if(enter.disabled)return
  enter.disabled=true
  enter.textContent='正在连接知识库…'
  notice.textContent=''
  try{
    const {v,bytes}=await prepare()
    enter.textContent='正在验证密码…'
    const material=await crypto.subtle.importKey('raw',enc.encode(field.value.trim()),'PBKDF2',false,['deriveKey'])
    const key=await crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt:fromHex(v.salt),iterations:600000},material,{name:'AES-GCM',length:256},false,['decrypt'])
    enter.textContent='正在读取正文…'
    const next=await load(v,key,bytes)
    pending=null
    enter.textContent='正在打开图谱…'
    const url=URL.createObjectURL(new Blob([next.content.app],{type:'text/javascript'}))
    try{reader=await import(url)}finally{URL.revokeObjectURL(url)}
    active=next
    session=key
    field.value=''
    $('#cover').textContent=active.content.css
    document.body.innerHTML=active.content.layout
    $('#lock').onclick=lock
    $('#reload').onclick=check
    reader.update(active.content,active.media,active.loadMedia)
    setInterval(check,120000)
    document.addEventListener('visibilitychange',check)
    window.addEventListener('pageshow',e=>{if(e.persisted)lock()})
  }catch(e){
    if(!$('#gate'))return lock()
    notice.classList.add('failure')
    notice.textContent=e.name==='OperationError'?'密码不正确，请重新输入。':'读取失败，请检查网络并刷新页面重试。'
    field.select()
  }finally{enter.disabled=false;enter.textContent='解锁阅读'}
})
if(window.top!==window.self||!crypto.subtle||!window.DecompressionStream){
  notice.textContent='请在新版浏览器中直接打开 HTTPS 网址。'
}else{
  enter.disabled=false
  notice.textContent=info
  prepare()
}
