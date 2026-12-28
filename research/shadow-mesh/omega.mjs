// ECI Ω offline evidence SDK. Node built-ins only. No private inputs in exports.
import {createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify} from "node:crypto";
import {readFileSync, writeFileSync, statSync} from "node:fs";
import {fileURLToPath} from "node:url";
import {resolve} from "node:path";

const root = "https://github.com/Arash-Mansourpour/ECI-Showcase";
const topic = "shadow-coverage-01";
const path = name => new URL(name, import.meta.url);
const must = (v, msg) => {if (!v) throw Error(msg)};
const sha = bytes => createHash("sha256").update(bytes).digest("hex");
const source = name => readFileSync(path(name),"utf8").replace(/\r\n/g,"\n");
const suite = JSON.parse(source("mission.json"));
const sorted = xs => [...xs].sort();
const pack = x => Array.isArray(x) ? "["+x.map(pack).join(",")+"]" :
    x && typeof x==="object" ? "{"+Object.keys(x).sort().map(k=>JSON.stringify(k)+":"+pack(x[k])).join(",")+"}" : JSON.stringify(x);
const same = (a,b) => pack(a)===pack(b);
function load(file) {
  must(statSync(file).isFile() && statSync(file).size<=262144,"regular file <=256 KiB required");
  return JSON.parse(readFileSync(file,"utf8").replace(/^\uFEFF/,""));
}
function save(file,obj) {writeFileSync(file,JSON.stringify(obj,null,2)+"\n",{flag:"wx"})}
function local() {
  must(sha(source("../../conformance/vectors.json"))===suite.dataset_sha256,"wrong dataset");
  must(sha(source("arena.py"))===suite.scorer_sha256 && suite.mission===topic,"wrong scorer");
}
function tags(ids) {
  must(Array.isArray(ids) && ids.length===8 && new Set(ids).size===8 &&
       ids.every(i=>typeof i==="string" && Object.hasOwn(suite.tags,i)), "invalid eight-case selection");
  return new Set(ids.flatMap(i=>suite.tags[i]));
}
// Independent score computation from the frozen manifest. No Python execution.
export function reproduce(entry) {
  must(same(sorted(Object.keys(entry)),["alias","ids","mission"]) && entry.mission===topic &&
       typeof entry.alias==="string" && /^[a-z][a-z0-9-]{1,39}$/.test(entry.alias),"invalid entry");
  const covered=tags(entry.ids), ids=sorted(entry.ids);
  const verdicts=sorted(covered).filter(t=>t.startsWith("verdict/"));
  const baselines=["edges","stride"].map(k=>tags(suite.examples[k]).size);
  return {entry:{mission:topic,alias:entry.alias,ids},selection_sha256:sha(pack([topic,suite.dataset_sha256,ids])),
    covered:covered.size,eligible:verdicts.length===4,baselines,delta:covered.size-Math.max(...baselines),
    extension_met:verdicts.length===4 && covered.size>=18 && suite.extension.include.every(t=>covered.has(t)),
    missing:sorted(new Set(Object.values(suite.tags).flat())).filter(t=>!covered.has(t))};
}
function fromReceipt(receipt) {
  const p=receipt.packet;
  must(sha(pack(p))===receipt.sha256 && p.suite_sha256===suite.dataset_sha256 &&
       p.scorer_sha256===suite.scorer_sha256,"wrong receipt digest or source");
  const r=reproduce(p.entry);
  must(["selection_sha256","covered","eligible","delta","extension_met"].every(k=>r[k]===p[k]) &&
       same([p.baselines.edges,p.baselines.stride],r.baselines) && same(r.missing,p.gaps.map(g=>g.tag)),
       "score mismatch");
  // Carry only recomputed public values. Never endorse arbitrary receipt metadata.
  return r;
}
function merkle(leaves) {
  let layer=leaves.map(x=>sha(Buffer.concat([Buffer.of(0),Buffer.from(pack(x))])));
  while(layer.length>1) {
    const next=[];
    for(let i=0;i<layer.length;i+=2) next.push(i+1===layer.length?layer[i]:
      sha(Buffer.concat([Buffer.of(1),Buffer.from(layer[i],"hex"),Buffer.from(layer[i+1],"hex")])));
    layer=next;
  }
  return layer[0];
}
function keyId(key) {return sha(key.export({type:"spki",format:"der"}))}
const message = (type,payload) => Buffer.from("ECI-OMEGA/1/"+type+"\n"+pack(payload));
function seal(type,payload,key) {
  must(key.asymmetricKeyType==="ed25519","Ed25519 only");
  return {payload,signature:sign(null,message(type,payload),key).toString("base64")};
}
function check(type,seal,key) {
  const sig=Buffer.from(seal.signature,"base64");
  must(sig.length===64 && sig.toString("base64")===seal.signature &&
       key.asymmetricKeyType==="ed25519" && verify(null,message(type,seal.payload),key,sig),"invalid signature");
  return seal.payload;
}
function checkpoint(rows,issuer) {
  must(rows.length>0 && rows.length<=100 && new Set(rows.map(r=>r.selection_sha256)).size===rows.length,
    "need 1..100 unique selections");
  return {version:1,mission:topic,showcase:root,founder:"Arash Mansourpour",issuer,
    source_commit:suite.source_commit,capability:{protocol:"AM-MEP/0.1",budget:suite.budget,
      input:"catalog ids",network:false,permissions:[],replay:"python arena.py replay <receipt>"},
    manifest:sha(source("mission.json")),reference_sha256:sha(source("reference.json")),
    suite:suite.dataset_sha256,count:rows.length,merkle_root:merkle(rows),
    scope:"synthetic local coverage only",independent:false,sealed_evaluation:false,credit:null,promotion:false};
}
function issue(receipts,privateKey) {
  local();
  const pub=createPublicKey(privateKey), rows=receipts.map(fromReceipt);
  return {rows,checkpoint:seal("checkpoint",checkpoint(rows,keyId(pub)),privateKey)};
}
export function audit(bundle,publicKey,revocations) {
  local();
  const cp=check("checkpoint",bundle.checkpoint,publicKey);
  must(Array.isArray(bundle.rows) && bundle.rows.length<=100,"bad size");
  const rows=bundle.rows.map(r=>reproduce(r.entry));
  must(same(rows,bundle.rows) && same(checkpoint(rows,keyId(publicKey)),cp),"replay mismatch");
  const id=sha(pack(cp));
  for (const rev of revocations) {
    const payload=check("revoke",rev,publicKey);
    must(payload.issuer===cp.issuer && /^[a-f0-9]{64}$/.test(payload.id),"wrong revocation");
    must(payload.id!==id,"revoked checkpoint");
  }
  return {id,issuer:cp.issuer,merkle_root:cp.merkle_root,reproduced:rows.length,
    supplied_revocations:revocations.length,identity_verified:false,independent:false,promotion:false};
}
function main([cmd,...args]) {
  const privateKey=()=>createPrivateKey(readFileSync(0));
  const readPub=f=>createPublicKey(readFileSync(f));
  if(cmd==="demo" && args.length===1) {
    const pair=generateKeyPairSync("ed25519");
    const result=issue(["example.json","multilingual.json","variant.json","repair.json"].map(f=>load(path(f))),pair.privateKey);
    writeFileSync(args[0]+".pub",pair.publicKey.export({type:"spki",format:"pem"}),{flag:"wx"});
    save(args[0]+".json",result);
  } else if(cmd==="issue" && args.length>1) {
    save(args[0],issue(args.slice(1).map(load),privateKey()));
  } else if(cmd==="verify" && args.length>=2) {
    console.log(JSON.stringify(audit(load(args[0]),readPub(args[1]),args.slice(2).map(load)),null,2));
  } else if(cmd==="revoke" && args.length===2) {
    const key=privateKey(), a=audit(load(args[0]),createPublicKey(key),[]);
    save(args[1],seal("revoke",{id:a.id,issuer:a.issuer},key));
  } else if(cmd==="review" && args.length>=3) {
    const key=privateKey(), a=audit(load(args[0]),readPub(args[1]),args.slice(3).map(load));
    const reviewer=keyId(createPublicKey(key));
    must(reviewer!==a.issuer,"same signing key");
    save(args[2],seal("review",{id:a.id,reviewer,scope:"manifest replay only"},key));
  } else if(cmd==="verify-review" && args.length>=4) {
    const a=audit(load(args[0]),readPub(args[1]),args.slice(4).map(load));
    const pub=readPub(args[3]), reviewer=keyId(pub);
    must(reviewer!==a.issuer && same(check("review",load(args[2]),pub),
      {id:a.id,reviewer,scope:"manifest replay only"}),"review mismatch");
    console.log(JSON.stringify({...a,reviewer,distinct_review_key:true},null,2));
  } else throw Error("See README.md for demo, issue, verify, revoke, review and verify-review");
}
if (process.argv[1] && resolve(process.argv[1])===fileURLToPath(import.meta.url)) {
  try {main(process.argv.slice(2))} catch (error) {
    console.error("Evidence operation failed:",error instanceof SyntaxError?"malformed input":error.message);
    process.exitCode=1;
  }
}
