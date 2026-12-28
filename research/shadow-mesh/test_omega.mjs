// Execute only the local CLI. Two ephemeral keys, no private files.
import {strict as assert} from "node:assert";
import {generateKeyPairSync} from "node:crypto";
import {spawnSync} from "node:child_process";
import {mkdtempSync, rmSync, writeFileSync, readFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {fileURLToPath} from "node:url";
import {test} from "node:test";

const cwd = fileURLToPath(new URL(".", import.meta.url));
test("offline proof lifecycle", async t => {
  const tmp = mkdtempSync(join(tmpdir(),"shadow-omega-"));
  t.after(() => rmSync(tmp,{recursive:true,force:true}));
  const file = name => join(tmp,name);
  function identity(name) {
    const {publicKey, privateKey}=generateKeyPairSync("ed25519");
    writeFileSync(file(name),publicKey.export({format:"pem",type:"spki"}));
    return privateKey.export({format:"pem",type:"pkcs8"});
  }
  const issuer=identity("issuer"), reviewer=identity("reviewer");
  const invoke=(args,input,reason)=>{
    const result=spawnSync(process.execPath,["omega.mjs", ...args],{cwd,input,encoding:"utf8"});
    assert.equal(result.status,reason ? 1 : 0,result.stderr);
    if(reason) assert.match(result.stderr,reason);
    else if(result.stdout) return JSON.parse(result.stdout);
  };
  const b=file("bundle"), pub=file("issuer"), r=file("review"), other=file("reviewer"), revoke=file("revoked");
  const sources=["example.json","multilingual.json","variant.json"];
  invoke(["issue",b,...sources],issuer);
  await t.test("three rows, odd leaf carried",()=>{
    const a=invoke(["verify",b,pub]);
    assert.equal(a.reproduced,3);
    const full=file("full");
    invoke(["issue",full,...sources,"repair.json"],issuer);
    const demo=invoke(["verify","pilot.json","pilot.pub"]);
    assert.equal(demo.reproduced,4);
    assert.equal(invoke(["verify",full,pub]).merkle_root,demo.merkle_root);
    assert.notEqual(a.merkle_root,demo.merkle_root);
    assert.equal(a.independent,false);
  });
  await t.test("reject wrong issuer",()=>invoke(["verify",b,other],null,/invalid signature/));
  await t.test("reject duplicate selection",()=>invoke(["issue",file("dup"),sources[0],sources[0]],issuer,/unique/));
  await t.test("reject modified scores, order and checkpoint",()=>{
    const change=(modify,reason)=>{
      const copy=JSON.parse(readFileSync(b,"utf8"));
      modify(copy);
      writeFileSync(file("bad"),JSON.stringify(copy));
      invoke(["verify",file("bad"),pub],null,reason);
    };
    change(data=>data.rows[0].covered++,/replay mismatch/);
    change(data=>data.rows.reverse(),/replay mismatch/);
    change(data=>data.checkpoint.payload.promotion=true,/invalid signature/);
  });
  await t.test("separate reviewer key required",()=>{
    invoke(["review",b,pub,r],issuer,/same signing key/);
    invoke(["review",b,pub,r],reviewer);
    const a=invoke(["verify-review",b,pub,r,other]);
    assert.equal(a.distinct_review_key,true);
    assert.equal(a.identity_verified,false);
    invoke(["verify-review",b,pub,r,pub],null,/review mismatch/);
  });
  await t.test("signed revocation blocks verification and review",()=>{
    invoke(["revoke",b,revoke],issuer);
    invoke(["verify",b,pub,revoke],null,/revoked checkpoint/);
    invoke(["verify-review",b,pub,r,other,revoke],null,/revoked checkpoint/);
    invoke(["review",b,pub,file("again"),revoke],reviewer,/revoked checkpoint/);
  });
});
