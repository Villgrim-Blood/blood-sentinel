import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
export const sha = data => createHash('sha256').update(data).digest('hex');
export const canon = v => Array.isArray(v) ? '['+v.map(canon).join(',')+']' : v !== null && typeof v==='object' ? '{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+canon(v[k])).join(',')+'}' : JSON.stringify(v);
export function fail(s){throw new Error(s)}
const CAPS=['Fs','Net','Process','Env','Stdio','Tty','Clock','Random','Db','Scheduler'];
const SCHEMA={
 Package:['name','trust','version','src','entry','caps','test_caps','ffi','windows','batches','unloaded','deps','test_deps','grants','toolchain'],
 Workspace:['members','default','grants','toolchain'],
 Lock:['deps'],
 Dep:['name','source','caps','allow_ffi','allow_callbacks'],
 Grant:['via','source','caps','allow_ffi','allow_callbacks'],
 LockedDep:['name','url','version','ref','commit','hash','path','deps','caps','allow_ffi','allow_callbacks','test_only'],
 Ffi:['symbols','archives','links'],
 '.Path':['path'],'.Git':['url','rev','tag','branch','version','path','hash']
};
const list=v=>Array.isArray(v)?v:fail('expected array');
const string=v=>typeof v==='string'&&v.length&&v.length<=4096?v:fail('expected nonempty bounded string');
const bool=v=>typeof v==='boolean'?v:fail('expected bool');
function record(v,type){if(!v||v.type!==type)fail('expected '+type);return v.fields}
function fields(r,allowed){for(const k of Object.keys(r))if(!allowed.includes(k))fail('unsupported field '+k)}
export function parse(text,file){
 let i=0,n=0; const starts=[0]; for(let p=0;p<text.length;p++)if(text[p]==='\n')starts.push(p+1); const at=()=>{let lo=0,hi=starts.length;while(lo+1<hi){let mid=(lo+hi)>>1;if(starts[mid]<=i)lo=mid;else hi=mid}return {file,line:lo+1,column:i-starts[lo]+1}};
 const err=m=>fail(file+':'+at().line+':'+at().column+' '+m);
 function ws(){while(i<text.length){if(/\s/.test(text[i]))i++;else if(text.startsWith('//',i)){while(i<text.length&&text[i]!=='\n')i++}else break}}
 function take(c){ws();if(text[i]===c){i++;return true}return false}
 function need(c){if(!take(c))err('expected '+c)}
 function ident(){ws();const m=/^\.?[A-Za-z_][A-Za-z0-9_]*/.exec(text.slice(i));if(!m)err('expected literal identifier');i+=m[0].length;return m[0]}
 function value(depth=0){
  ws();if(++n>40000||depth>24)err('input complexity limit');
  if(text[i]==='"'){let j=i++;while(i<text.length&&text[i]!=='"'){if(text[i]==='\\'){i++;if(!['"','\\'].includes(text[i]))err('unsupported escape')}else if(text[i]<' '||text[i]==='$')err('unsupported string syntax');i++}if(i>=text.length)err('unterminated string');i++;return JSON.parse(text.slice(j,i))}
  if(take('[')){let a=[];while(!take(']')){let v=value(depth+1);a.push(v);if(take(','))continue;ws();if(text[i]!==']'&&!(v&&typeof v==='object'&&v.type))err('expected comma');}return a}
  let loc=at(),type=ident();
  if(take('{')){if(!Object.hasOwn(SCHEMA,type))err('unsupported record '+type);let f=Object.create(null);while(!take('}')){let k=ident();if(!SCHEMA[type].includes(k))err('unsupported field '+type+'.'+k);if(Object.hasOwn(f,k))err('duplicate field '+k);need(':');f[k]=value(depth+1);const end=i;if(!take(',')&&text[i]!=='}'&&!text.slice(end,i).includes('\n'))err('expected comma, newline or }')}return {type,fields:f,loc}}
  if(type==='true'||type==='false')return type==='true';
  if(type.startsWith('.'))return {variant:type,loc};
  err('unsupported literal '+type)
 }
 const out=value();ws();if(i!==text.length)err('trailing input');return out;
}
function safeRelative(v){string(v);if(v.includes('\\')||v.includes(':')||v.startsWith('/')||v.split('/').some(x=>!x||x==='.'||x==='..')||/[\x00-\x1f*?\[\]]/.test(v))fail('unsupported or unsafe relative path: '+v);return v}
function localPath(from,v){string(v);if(v.startsWith('/')||v.includes('\\')||v.includes(':')||/[\x00-\x1f*?\[\]]/.test(v))fail('unsafe local dependency path');let p=path.posix.normalize(path.posix.join(from,v));if(p==='..'||p.startsWith('../'))fail('dependency escapes root');return p}
export function snapshot(root,profile){
 if(!['0.0.29','0.0.30'].includes(profile))fail('unsupported compiler profile');
 root=path.resolve(root);if(fs.realpathSync(root)!==root||!fs.lstatSync(root).isDirectory())fail('root must be real directory');
 let total=0,files=[],declarations=[],facts=new Map(),packages=new Map(),pending=[],locks=new Map();
 function access(rel,optional=false){let full=root;for(const part of safeRelative(rel).split('/')){full=path.join(full,part);let st;try{st=fs.lstatSync(full)}catch(e){if(optional&&e.code==='ENOENT')return null;throw e}if(st.isSymbolicLink())fail('symlink rejected: '+rel)}return full}
 function read(rel,optional=false){let full=access(rel,optional);if(!full)return null;let st=fs.lstatSync(full);if(!st.isFile()||st.size>1048576||total+st.size>8388608)fail('file limit: '+rel);let b=fs.readFileSync(full);total+=b.length;if(total>8388608||b.length>1048576)fail('input byte limit');let t=new TextDecoder('utf-8',{fatal:true}).decode(b);files.push({file:rel,sha256:sha(b)});return parse(t,rel)}
 function fact(scope,kind,value,loc){let data={scope,kind,value},id=sha(canon(data));if(facts.has(id))fail('duplicate authority fact '+kind+' '+canon(scope));facts.set(id,{id,...data,evidence:loc});if(facts.size>4096)fail('fact limit')}
 function perms(scope,r,loc,field='caps',unbounded=false){const mode=Object.hasOwn(r,field)?'explicit':'omitted';declarations.push({scope,field,mode,evidence:loc});if(mode==='omitted'&&unbounded)fact(scope,field+'-omitted','unbounded-review',loc);let vs=mode==='explicit'?list(r[field]).map(x=>x&&x.variant?.slice(1)):unbounded?CAPS:[];for(const c of vs){if(!CAPS.includes(c))fail('unknown capability '+c);fact(scope,field,c,loc)}}
 function ffi(scope,r,loc){if(Object.hasOwn(r,'allow_ffi')){if(bool(r.allow_ffi))fact(scope,'allow_ffi',true,loc)}if(Object.hasOwn(r,'allow_callbacks')){for(const cb of list(r.allow_callbacks))fact(scope,'allow_callback',string(cb),loc)}}
 function source(scope,s,loc,dir,grant=false){if(s===undefined){if(grant)fail('grant needs source');fact(scope,'source','.Workspace(implicit)',loc);return {kind:'.Workspace'}}if(s?.variant){if(!['.Blood','.Workspace'].includes(s.variant)||grant&&s.variant!=='.Blood')fail('unsupported source '+s.variant);fact(scope,'source',s.variant,loc);return {kind:s.variant}}if(s?.type==='.Path'&&!grant){let p=localPath(dir,record(s,'.Path').path);fact(scope,'source-path',p,loc);return {kind:'.Path',path:p}}if(s?.type==='.Git'){let r=record(s,'.Git');if(grant)fields(r,['url','path']);string(r.url);if(!grant&&Object.keys(r).filter(k=>['rev','tag','branch'].includes(k)).length!==1)fail('Git source requires exactly one ref selector');for(const k of Object.keys(r))fact(scope,'git-'+k,string(r[k]),loc);return {kind:'.Git',...r}}fail('unknown source')}
 function grants(scope,gs,dir){for(const g of list(gs)){let r=record(g,'Grant'),via=list(r.via).map(string);if(!via.length)fail('empty grant path');let s=[...scope,'grant',via];fact(s,'grant',true,g.loc);source(s,r.source,g.loc,dir,true);perms(s,r,g.loc);ffi(s,r,g.loc)}}
 function pkg(dir,node){let r=record(node,'Package'),name=string(r.name),scope=['package',dir,name];if(packages.has(name))fail('duplicate package '+name);packages.set(name,dir);fact(scope,'package',true,node.loc);for(const k of ['version','src','entry','toolchain','trust','windows','batches','unloaded'])if(Object.hasOwn(r,k)){if(!['version','src','entry','toolchain'].includes(k))fail('unsupported package field '+k);fact(scope,'package-'+k,string(r[k]),node.loc)}
  perms(scope,r,node.loc,'caps',true);perms(scope,r,node.loc,'test_caps',true);
  if(r.ffi!==undefined){let f=record(r.ffi,'Ffi');fact(scope,'ffi-enabled',true,r.ffi.loc);for(const k of ['links','archives'])if(f[k]!==undefined&&list(f[k]).length)fail('unsupported FFI '+k);if(f.symbols!==undefined)for(const sym of list(f.symbols))fact(scope,'ffi-symbol',string(sym),r.ffi.loc)}
  if(r.grants!==undefined){if(dir!=='.')fail('member grants unsupported');grants(scope,r.grants,dir)}
  for(const mode of ['deps','test_deps'])if(r[mode]!==undefined)for(const d of list(r[mode])){let x=record(d,'Dep'),n=string(x.name),s=[...scope,mode,n];fact(s,'dependency',true,d.loc);let src=source(s,x.source,d.loc,dir);perms(s,x,d.loc);ffi(s,x,d.loc);pending.push({n,mode,src})}
 }
 let ws=read('workspace.blood',true),pk=read('package.blood',true);if(ws&&pk||!ws&&!pk)fail('expected exactly one root manifest');
 if(ws){let r=record(ws,'Workspace');let members=list(r.members).map(safeRelative);if(!members.length||members.length>128||new Set(members).size!==members.length)fail('invalid member list');for(const m of members){fact(['workspace'],'member',m,ws.loc);pkg(m,read(m+'/package.blood'))}for(const k of ['default','toolchain'])if(r[k]!==undefined)fact(['workspace'],k,string(r[k]),ws.loc);if(r.grants!==undefined)grants(['workspace'],r.grants,'.')}else pkg('.',pk);
 let lock=read('package.lock',true);
 if(lock){let r=record(lock,'Lock');for(const l of list(r.deps)){let x=record(l,'LockedDep'),n=string(x.name),s=['lock',n];if(locks.has(n))fail('duplicate locked dependency '+n);for(const k of ['url','version','ref','commit','hash','path'])if(x[k]!==undefined)fact(s,k,string(x[k]),l.loc);if(!x.url||!x.commit||!x.hash||!x.path||!/^([0-9a-f]{40}|[0-9a-f]{64})$/.test(x.commit)||!/^blake3:[0-9a-f]{64}$/.test(x.hash))fail('missing or invalid lock provenance '+n);locks.set(n,x);fact(s,'locked-dependency',true,l.loc);if(x.test_only!==undefined)fact(s,'test-only',bool(x.test_only),l.loc);else fact(s,'test-only',false,l.loc);perms(s,x,l.loc);ffi(s,x,l.loc);if(x.deps!==undefined)for(const edge of list(x.deps))fact(s,'dependency-edge',string(edge),l.loc)}}
 for(const d of pending){if(d.src.kind==='.Workspace'){if(!packages.has(d.n))fail('unresolved workspace dep '+d.n)}else if(d.src.kind==='.Path'){if(packages.get(d.n)!==d.src.path)fail('path dependency must be explicit workspace member '+d.n)}else{let l=locks.get(d.n);if(!l)fail('missing lock entry '+d.n);if(d.mode==='deps'&&l.test_only===true)fail('runtime dep is test-only in lock');if(d.src.kind==='.Git'&&(l.url!==d.src.url||d.src.path!==undefined&&l.path!==d.src.path||d.src.hash!==undefined&&l.hash!==d.src.hash||d.src.rev!==undefined&&l.commit!==d.src.rev||d.src.tag!==undefined&&l.ref!=='refs/tags/'+d.src.tag||d.src.branch!==undefined&&l.ref!=='refs/heads/'+d.src.branch||d.src.version!==undefined&&l.version!==d.src.version))fail('Git lock disagrees with declaration '+d.n);if(d.src.kind==='.Blood'&&l.url!=='https://github.com/anomalyco/blood.git')fail('unexpected .Blood lock origin '+d.n)}}
 for(const [n,l] of locks)for(const d of l.deps||[])if(!locks.has(d)&&!packages.has(d)&&d!=='std')fail('unresolved lock edge '+n+' -> '+d);
 const body={schema:1,profile,declarations:declarations.sort((a,b)=>canon(a)<canon(b)?-1:1),files:files.sort((a,b)=>a.file<b.file?-1:1),facts:[...facts.values()].sort((a,b)=>a.id<b.id?-1:1)};return {...body,digest:sha(canon(body))}
}
