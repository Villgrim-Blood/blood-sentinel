#!/usr/bin/env node
import fs from 'node:fs';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {snapshot,canon,sha,fail} from './snapshot.mjs';
const help=`Blood Sentinel (unofficial) 0.1.0-rc.1
  inspect ROOT --profile 0.0.30 [--json]
  diff BEFORE AFTER --profile 0.0.30 [--json]
  draft ROOT --profile 0.0.30 --out FILE
  seal ROOT --profile 0.0.30 --draft FILE --reviewer NAME --out FILE
  gate BEFORE AFTER --profile 0.0.30 --baseline FILE --baseline-sha256 HASH
       [--approved-after FILE --approved-after-sha256 HASH] [--json]
All inputs are local. Exit 0 pass, 2 invalid/unsupported, 3 authority expansion.
`;
const binary=fileURLToPath(new URL('../build/sentinel-core',import.meta.url));
function strictJSON(t){
 // Scan JSON before parsing; JSON.parse alone silently accepts duplicate object keys.
 let i=0;const ws=()=>{while(/[\t\r\n ]/.test(t[i]||'x'))i++};const ch=c=>{ws();if(t[i++]!==c)fail('invalid policy JSON')};
 function str(){ws();let s=i;ch('"');while(i<t.length){let c=t[i++];if(c==='\\')i++;else if(c==='"')return JSON.parse(t.slice(s,i))}fail('unterminated policy string')}
 function scan(depth=0){if(depth>64)fail('policy nesting limit');ws();if(t[i]==='{'){i++;let seen=new Set();ws();if(t[i]==='}'){i++;return}while(true){let k=str();if(seen.has(k))fail('duplicate policy key '+k);seen.add(k);ch(':');scan(depth+1);ws();let c=t[i++];if(c==='}')break;if(c!==',')fail('invalid policy object')}}else if(t[i]==='['){i++;ws();if(t[i]===']'){i++;return}while(true){scan(depth+1);ws();let c=t[i++];if(c===']')break;if(c!==',')fail('invalid policy array')}}else if(t[i]==='"')str();else{let m=/^(true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[Ee][+-]?[0-9]+)?)/.exec(t.slice(i));if(!m)fail('invalid policy value');i+=m[0].length}}
 scan();ws();if(i!==t.length)fail('trailing policy data');return JSON.parse(t)
}
function policyRead(file,hash){let s=fs.lstatSync(file);if(!s.isFile()||s.isSymbolicLink()||s.size>4194304)fail('invalid policy file');let b=fs.readFileSync(file);if(b.length>4194304)fail('policy size limit');if(hash!==undefined&&(!/^[0-9a-f]{64}$/.test(hash)||sha(b)!==hash))fail('policy SHA-256 mismatch');return strictJSON(new TextDecoder('utf-8',{fatal:true}).decode(b))}
function keys(obj,wanted){if(!obj||Array.isArray(obj)||Object.keys(obj).sort().join(',')!==wanted.sort().join(','))fail('incorrect policy schema')}
function verify(p,s,state){keys(p,state==='reviewed'?['schema','state','snapshot','reviewer','facts']:['schema','state','snapshot','facts']);if(p.schema!==1||p.state!==state||p.snapshot!==s.digest||!Array.isArray(p.facts)||p.facts.length!==s.facts.length)fail('stale or invalid policy snapshot');if(state==='reviewed'&&(typeof p.reviewer!=='string'||!p.reviewer.trim()))fail('missing reviewer');for(let i=0;i<s.facts.length;i++){let row=p.facts[i];keys(row,['id','scope','kind','value','approved','reason']);let expected=s.facts[i];for(const k of ['id','scope','kind','value'])if(canon(row[k])!==canon(expected[k]))fail('policy fact mismatch at '+i);if(row.approved!==true||typeof row.reason!=='string'||!row.reason.trim()||row.reason.length>2048)fail('unreviewed fact '+row.id)}}
function write(file,p){let data=JSON.stringify(p,null,2)+'\n';fs.writeFileSync(file,data,{flag:'wx',mode:0o600});console.log(JSON.stringify({file,sha256:sha(data)},null,2))}
function nativeDiff(b,a,approved){
 let ids=x=>x.facts.map(f=>f.id),before=ids(b),after=ids(a);
 let input=[approved?'APPROVED':'DENY',...before,'AFTER',...after,'END',''].join('\n');
 let proc=spawnSync(binary,[],{input,encoding:'utf8',timeout:15000,maxBuffer:600000,windowsHide:true,env:{PATH:process.env.PATH||''}});
 if(proc.error||proc.signal||![0,3].includes(proc.status))fail('native policy core failed or unavailable; build trusted core first');
 let added=[],removed=[];for(const line of proc.stdout.split('\n').filter(Boolean)){if(!/^[+-][a-f0-9]{64}$/.test(line))fail('invalid native response');(line[0]==='+'?added:removed).push(line.slice(1))}
 // Independent response integrity check, not a bypass or fallback.
 let bs=new Set(before),as=new Set(after),expectedA=after.filter(x=>!bs.has(x)),expectedR=before.filter(x=>!as.has(x));
 if(canon(added)!==canon(expectedA)||canon(removed)!==canon(expectedR)||proc.status!==((added.length&&!approved)?3:0))fail('native response disagrees with protocol');
 let loc=(x,s)=>x.map(id=>s.facts.find(f=>f.id===id));
 return {exit:proc.status,added:loc(added,a),removed:loc(removed,b),before:b.digest,after:a.digest,approval:approved};
}
function print(r,json){if(json)console.log(JSON.stringify(r,null,2));else{console.log(r.exit===3?'BLOCKED: declared authority expanded':'PASS: no unreviewed declared expansion');for(const f of r.added)console.log('+ '+JSON.stringify(f.scope)+' '+f.kind+' '+JSON.stringify(f.value)+' ('+f.evidence.file+':'+f.evidence.line+')');for(const f of r.removed)console.log('- '+JSON.stringify(f.scope)+' '+f.kind+' '+JSON.stringify(f.value));console.log('before '+r.before+'\nafter  '+r.after)}}
function main(){let [cmd,...args]=process.argv.slice(2);if(!cmd||cmd==='--help'||cmd==='-h'){console.log(help);return 0}if(cmd==='--version'){console.log('0.1.0-rc.1');return 0}
 let opt=Object.create(null),pos=[];for(let i=0;i<args.length;i++){let k=args[i];if(k.startsWith('--')){if(Object.hasOwn(opt,k))fail('duplicate option '+k);if(k==='--json')opt[k]=true;else{if(!args[i+1]||args[i+1].startsWith('--'))fail('missing value for '+k);opt[k]=args[++i]}}else pos.push(k)}
 let spec={inspect:[1,'--json'],diff:[2,'--json'],draft:[1,'--out'],seal:[1,'--draft','--reviewer','--out'],gate:[2,'--baseline','--baseline-sha256','--approved-after','--approved-after-sha256','--json']}[cmd];if(!spec||pos.length!==spec[0])fail('invalid command or argument count');for(const k of Object.keys(opt))if(k!=='--profile'&&!spec.includes(k))fail('unknown option '+k);let need=k=>opt[k]||fail('required '+k),profile=need('--profile'),b=snapshot(pos[0],profile);
 if(cmd==='inspect'){console.log(JSON.stringify(b,null,2));return 0}
 if(cmd==='draft'){write(need('--out'),{schema:1,state:'draft',snapshot:b.digest,facts:b.facts.map(({evidence,...f})=>({...f,approved:false,reason:''}))});return 0}
 if(cmd==='seal'){let p=policyRead(need('--draft'));verify(p,b,'draft');let reviewer=need('--reviewer');if(!reviewer.trim()||reviewer.length>256)fail('invalid reviewer');write(need('--out'),{...p,state:'reviewed',reviewer});return 0}
 let a=snapshot(pos[1],profile),approved=false;
 if(cmd==='gate'){verify(policyRead(need('--baseline'),need('--baseline-sha256')),b,'reviewed');if(opt['--approved-after']!==undefined||opt['--approved-after-sha256']!==undefined){verify(policyRead(need('--approved-after'),need('--approved-after-sha256')),a,'reviewed');approved=true}}
 let result=nativeDiff(b,a,approved);print(result,opt['--json']);return result.exit
}
try{process.exitCode=main()}catch(e){let msg=e instanceof Error?e.message:String(e);if(process.argv.includes('--json'))console.log(JSON.stringify({exit:2,error:msg}));else console.error('INVALID: '+msg);process.exitCode=2}
