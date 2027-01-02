// SEILX Evidence CLI - regression suite.
//
// Synthetic data only. The sample packet is copied to a temporary folder. The
// repository itself is not changed.
//
// Usage, from the repository root, after npm ci --ignore-scripts:
//   node tests/regression.mjs <external-ca-file> <external-ca-sha256> [results.json]
//
// Requires openssl and GNU tar on PATH. Exit code 0 means that no case failed.
// Cases that the system does not permit are reported as NOT RUN, never as PASS.
import { spawnSync, spawn } from "node:child_process";
import { cpSync, mkdtempSync, writeFileSync, readFileSync, rmSync, mkdirSync, copyFileSync, existsSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { createHash } from "node:crypto";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const run = (cmd, args, cwd) => {
  const r = spawnSync(cmd, args, { cwd, encoding: "utf8" });
  if (r.error) throw new Error(`STOP: cannot run ${cmd}: ${r.error.message}`);
  return r;
};
const must = (cmd, args, cwd) => {
  const r = run(cmd, args, cwd);
  if (r.status !== 0) throw new Error(`STOP: ${cmd} ${args.slice(0, 2).join(" ")} failed:\n${r.stderr}`);
  return r.stdout.trim();
};

if (process.argv.length < 4) {
  console.error("Usage: node tests/regression.mjs <external-ca-file> <external-ca-sha256> [results.json]");
  process.exit(2);
}
// Record what was tested. A download without Git history has no commit.
const git = (...args) => {
  const r = spawnSync("git", ["-C", repo, ...args], { encoding: "utf8" });
  return r.status === 0 ? r.stdout.trim() : null;
};
const ownCheckout = existsSync(join(repo, ".git"));
const commit = ownCheckout ? git("rev-parse", "HEAD") : null;
const changes = commit ? git("status", "--porcelain") : null;
const source = {
  version: JSON.parse(readFileSync(join(repo, "package.json"), "utf8")).version,
  commit,
  // The tree ID depends only on the files, so it is the same in every commit of them.
  tree: commit ? git("rev-parse", "HEAD^{tree}") : null,
  uncommittedChanges: changes === null ? null : changes !== "",
};
const resultFile = process.argv[4] ? resolve(process.argv[4]) : null;
if (resultFile && existsSync(resultFile)) throw new Error("Results file already exists: " + resultFile);
const trustedCA = resolve(process.argv[2]);
const expectedCA = process.argv[3].toLowerCase();
const hash = p => createHash("sha256").update(readFileSync(p)).digest("hex");
if (hash(trustedCA) !== expectedCA) throw new Error("External CA digest mismatch");
const trust = ["--tsa-ca", trustedCA, "--tsa-ca-sha256", expectedCA];
const opensslVersion = must("openssl", ["version"]);

const work = mkdtempSync(join(tmpdir(), "seilx-regression-"));
const sample = join(repo, "examples", "Evidence_Packet_001");
const packet = (id) => {
  const p = join(work, id); cpSync(sample, p, { recursive: true }); return p;
};
if (!readFileSync(join(sample,"hashes.sha256"),"utf8").includes("  manifest.json"))
  throw new Error("The sample packet is not in v0.2 format.");
const verify = (p, extra = []) => {
  const r = run(process.execPath, ["--no-warnings", "--experimental-strip-types", join(repo, "src", "cli.ts"), "verify", p, "--json", ...extra], repo);
  let j;
  try { j = JSON.parse(r.stdout); } catch { throw new Error("STOP: no JSON report. Was npm ci run?\n" + r.stderr); }
  return { exit: r.status, ok: j.ok, status: j.summary.status, checks: j.checks, allChecks: j.checks.map(c => `${c.status} ${c.name}`), notPass: j.checks.filter((c) => c.status !== "PASS").map((c) => `${c.status} ${c.name}`) };
};

// Throwaway certificate authority and timestamp authority, created locally.
const tsa = join(work, "tsa"); mkdirSync(tsa);
writeFileSync(join(tsa, "c.cnf"), `[req]
distinguished_name=dn
prompt=no
[dn]
CN=Throwaway Test
[ca]
basicConstraints=critical,CA:TRUE
[v3]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,timeStamping
[tsa]
default_tsa=t
[t]
serial=serial
crypto_device=builtin
signer_cert=tsa.crt
certs=ca.pem
signer_key=tsa.key
signer_digest=sha256
default_policy=1.2.3.4
digests=sha256
accuracy=secs:1
ordering=no
tsa_name=no
ess_cert_id_chain=no
ess_cert_id_alg=sha256
`);
writeFileSync(join(tsa, "serial"), "01\n");
must("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-config", "c.cnf", "-extensions", "ca", "-keyout", "ca.key", "-out", "ca.pem", "-days", "30"], tsa);
must("openssl", ["req", "-new", "-newkey", "rsa:2048", "-nodes", "-config", "c.cnf", "-subj", "/CN=Throwaway TSA", "-keyout", "tsa.key", "-out", "tsa.csr"], tsa);
must("openssl", ["x509", "-req", "-in", "tsa.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-set_serial", "2", "-out", "tsa.crt", "-days", "30", "-extfile", "c.cnf", "-extensions", "v3"], tsa);
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
const forge = (p) => {
  const ts = join(p, "timestamps");
  for (const f of ["neomundi.tsr", "neomundi.tsq", "evidence.tsr", "evidence.tsq", "association.tsr", "association.tsq"]) rmSync(join(ts, f), { force: true });
  for (const [out, src] of [["neomundi", "neomundi_artifact"], ["evidence", "evidence"], ["association", "association"]]) {
    copyFileSync(join(p, `${src}.json`), join(tsa, "data.json"));
    must("openssl", ["ts", "-query", "-config", "c.cnf", "-data", "data.json", "-sha256", "-cert", "-out", "q.tsq"], tsa);
    must("openssl", ["ts", "-reply", "-config", "c.cnf", "-section", "t", "-queryfile", "q.tsq", "-out", "r.tsr"], tsa);
    copyFileSync(join(tsa, "r.tsr"), join(ts, `${out}.tsr`));
    sleep(1500);
  }
  copyFileSync(join(tsa, "ca.pem"), join(ts, "tsa_ca.pem"));
  copyFileSync(join(tsa, "tsa.crt"), join(ts, "tsa.crt"));
};

// Creating a file link on Windows needs administrator rights or Developer Mode.
class NotPermitted extends Error {}
const linked = (id, type) => {
  const p=packet(id), target=join(work,id+"-target");
  if (type==="file") writeFileSync(target,"{}"); else mkdirSync(target);
  try { symlinkSync(target,join(p,"linked"),type); }
  catch(e) {
    if (["EPERM","EACCES","ENOSYS","ENOTSUP"].includes(e.code)) throw new NotPermitted(e.code);
    throw e;
  }
  return verify(p,trust);
};
const cases = [
  ["C0", "Trusted CA, intact migrated sample and simulated external key/manifest reference", true, "PASS timestamps:verify", () => {
    const p=packet("C0"), key=join(work,"c0-external.pem");
    copyFileSync(join(sample,"public_key.pem"),key);
    return verify(p,[...trust,"--external-key",key,"--manifest-sha256",hash(join(sample,"manifest.json"))]);
  }],
  ["C1", "Changed evidence", false, "FAIL hashes.sha256:mismatch", () => {
    const p = packet("C1"), f = join(p, "evidence.json");
    writeFileSync(f, readFileSync(f,"utf8") + " ");
    return verify(p, trust);
  }],
  ["G1", "No external TSA trust", false, "FAIL timestamps:trust", () => { const p = packet("G1"); forge(p); return verify(p); }],
  ["G1b", "Replacement TSA with matching external signing key", false, "FAIL timestamps:verify", () => {
    const p = packet("G1b"); forge(p);
    const k = join(work, "external.pem"); copyFileSync(join(sample, "public_key.pem"), k);
    return verify(p, [...trust, "--external-key", k]);
  }],
  ["G2", "Empty checksum list", false, "FAIL hashes.sha256:required", () => {
    const p = packet("G2"); writeFileSync(join(p,"hashes.sha256"),""); return verify(p,trust);
  }],
  ["G3", "Extra file", true, "WARN package:unlisted", () => {
    const p = packet("G3"); writeFileSync(join(p,"extra.json"),"{}"); return verify(p,trust);
  }],
  ["G4", "Manifest byte change", false, "FAIL hashes.sha256:mismatch", () => {
    const p = packet("G4"), f=join(p,"manifest.json"); writeFileSync(f,readFileSync(f,"utf8")+" "); return verify(p,trust);
  }],
  ["G5", "Missing evidence timestamp", false, "FAIL timestamps:required", () => {
    const p=packet("G5"); rmSync(join(p,"timestamps","evidence.tsr")); return verify(p,trust);
  }],
  ["G6", "Duplicate checksum", false, "FAIL hashes.sha256:entries", () => {
    const p=packet("G6"), f=join(p,"hashes.sha256"), raw=readFileSync(f,"utf8");
    writeFileSync(f,raw.trimEnd()+"\n"+raw.split(/\r?\n/)[0]+"\n"); return verify(p,trust);
  }],
  ["G7", "Unknown checksum path", false, "FAIL hashes.sha256:entries", () => {
    const p=packet("G7"), f=join(p,"hashes.sha256");
    writeFileSync(f,readFileSync(f,"utf8").trimEnd()+"\n"+"0".repeat(64)+"  ../synthetic-unused.txt\n");
    return verify(p,trust);
  }],
  ["G8", "Rehashed manifest with altered synthetic flag", false, "FAIL manifest:structure", () => {
    const p=packet("G8"), f=join(p,"manifest.json"), m=JSON.parse(readFileSync(f,"utf8"));
    m.synthetic=false; writeFileSync(f,JSON.stringify(m));
    const h=join(p,"hashes.sha256"); writeFileSync(h,readFileSync(h,"utf8").replace(/^[a-f0-9]{64}  manifest\.json$/m,hash(f)+"  manifest.json"));
    return verify(p,trust);
  }],
  ["G9", "Manifest rehashed against earlier external pin", false, "FAIL manifest:anchor", () => {
    const p=packet("G9"), f=join(p,"manifest.json"), pinned=hash(f), m=JSON.parse(readFileSync(f,"utf8"));
    m.built_at="2000-01-01T00:00:00Z"; writeFileSync(f,JSON.stringify(m));
    const h=join(p,"hashes.sha256"); writeFileSync(h,readFileSync(h,"utf8").replace(/^[a-f0-9]{64}  manifest\.json$/m,hash(f)+"  manifest.json"));
    return verify(p,[...trust,"--manifest-sha256",pinned]);
  }],
  ["G10", "README altered", false, "FAIL hashes.sha256:mismatch", () => {
    const p=packet("G10"); writeFileSync(join(p,"README.md"),"This packet is legally admissible"); return verify(p,trust);
  }],
  ["G11", "verify.md altered", false, "FAIL hashes.sha256:mismatch", () => {
    const p=packet("G11"); writeFileSync(join(p,"verify.md"),"Changed documentation"); return verify(p,trust);
  }],
  ["G12", "Bundled CA replaced; external CA still controls", true, "WARN timestamps:bundled-ca", () => {
    const p=packet("G12"); copyFileSync(join(tsa,"ca.pem"),join(p,"timestamps","tsa_ca.pem")); return verify(p,trust);
  }],
  ["G13", "Missing packet directory", false, "FAIL package:path", () => verify(join(work,"absent"),trust)],
  ["G14", "Packaged packet retains warning-level status", true, "NOTE package:auxiliary", () => {
    const p=packet("G14"), before=verify(p,trust);
    if (!before.ok) throw Error("Packaging control failed before package");
    must(process.execPath,["--experimental-strip-types",join(repo,"src","cli.ts"),"package",p,"--out",join(work,"package.tar.gz")],repo);
    const after=verify(p,trust);
    if (!existsSync(join(p,"REVIEW.md")) || before.status!==after.status || after.allChecks.includes("WARN package:unlisted"))
      throw Error("Package status or REVIEW.md classification changed unexpectedly");
    return after;
  }],
  ["G18", "CA file taken from inside the packet", false, "FAIL timestamps:trust", () => {
    const p=packet("G18"), inside=join(p,"timestamps","tsa_ca.pem"); copyFileSync(trustedCA,inside);
    const r=verify(p,["--tsa-ca",inside,"--tsa-ca-sha256",expectedCA]);
    if (!r.checks.some(c=>c.name==="timestamps:trust" && /outside the evidence packet/.test(c.detail)))
      throw Error("Rejected for another reason than the CA location");
    return r;
  }],
  ["G19", "Symbolic link to a file", false, "FAIL package:path", () => linked("G19","file")],
  ["G20", "Link to a directory (junction on Windows)", false, "FAIL package:path", () => linked("G20","junction")]
];
const results = cases.map(([id,description,expectedOk,check,fn]) => {
  try {
  const r=fn();
  // PASS checks are retained by verify() in allChecks, not notPass.
  const count=r.allChecks.filter(c=>c===check).length;
  const fileMatches = !["G10","G11","G12","G14"].includes(id) || r.checks.some(c=>c.status+" "+c.name===check && c.file===({G10:"README.md",G11:"verify.md",G12:"timestamps/tsa_ca.pem",G14:"REVIEW.md"})[id]);
  const extra = (id!=="C0" || (count===3 && r.status==="PASS" &&
    !r.allChecks.includes("WARN timestamps:bundled-ca"))) &&
    (id!=="G12" || r.allChecks.filter(c=>c==="PASS timestamps:verify").length===3);
  const met=extra && fileMatches && r.ok===expectedOk && count>0 && r.exit===(expectedOk?0:1);
  return {id,description,expectedOk,check,matchingChecks:count,actual:r,pass:met};
  } catch(e) {
    if (e instanceof NotPermitted) return {id,description,expectedOk,check,actual:{status:"NOT RUN",reason:e.message},pass:null,notRun:true};
    return {id,description,expectedOk,check,actual:{error:String(e)},pass:false};
  }
});
// Command-level checks: strict option rejection and local timestamp acquisition.
const cli = (...args) => run(process.execPath,["--experimental-strip-types",join(repo,"src","cli.ts"),...args],repo);
try {
 const unknown=cli("verify",sample,"--manifest-sha265","bad","--json");
 results.push({id:"G15",description:"Unknown option rejected",expected:"nonzero + Unknown option",actual:unknown.status,pass:unknown.status!==0 && /Unknown option/.test(unknown.stderr)});
} catch(e){results.push({id:"G15",actual:{error:String(e)},pass:false});}
const serverSource=join(tsa,"local-server.mjs");
writeFileSync(serverSource,`import http from "node:http";
import {writeFileSync,readFileSync} from "node:fs";
import {spawnSync} from "node:child_process";
const server=http.createServer((req,res)=>{
 if(req.url==="/fail"){res.writeHead(500).end("test failure");return;}
 if(req.method!=="POST"){res.writeHead(405).end();return;}
 let chunks=[];req.on("data",c=>chunks.push(c));req.on("end",()=>{
  writeFileSync("local.tsq",Buffer.concat(chunks));
  const r=spawnSync("openssl",["ts","-reply","-config","c.cnf","-section","t","-queryfile","local.tsq","-out","local.tsr"]);
  if(r.status!==0){res.writeHead(500).end("test TSA failed");return;}
  res.writeHead(200,{"Content-Type":"application/timestamp-reply"});res.end(readFileSync("local.tsr"));
 });
});
server.listen(0,"127.0.0.1",()=>writeFileSync("port.txt",String(server.address().port)));`);
const server=spawn(process.execPath,[serverSource],{cwd:tsa,stdio:"ignore"});
try {
  for(let i=0;i<100 && !existsSync(join(tsa,"port.txt"));i++)sleep(50);
  if(!existsSync(join(tsa,"port.txt")))throw Error("Local test TSA did not start");
  const url="http://127.0.0.1:"+readFileSync(join(tsa,"port.txt"),"utf8");
  const p=packet("G16");
  copyFileSync(join(tsa,"ca.pem"),join(p,"timestamps","tsa_ca.pem"));
  copyFileSync(join(tsa,"tsa.crt"),join(p,"timestamps","tsa.crt"));
  const r=cli("timestamp",p,"--tsa-url",url,"--json");
  let j;try {j=JSON.parse(r.stdout)}catch{}
  results.push({id:"G16",description:"Local TSA acquisition: WARN exit 0",expected:"WARN and 3 verified tokens",actual:{exit:r.status,final:j?.final_status,stderr:r.stderr},pass:r.status===0 && j?.final_status==="WARN" && j.results.length===3 && j.results.every(x=>x.verify_ok)});
  const bad=cli("timestamp",p,"--tsa-url",url+"/fail","--json");
  results.push({id:"G17",description:"TSA acquisition failure exit 1",expected:"exit 1",actual:bad.status,pass:bad.status===1});
} catch(e) {
 for(const id of ["G16","G17"]) if(!results.some(r=>r.id===id)) results.push({id,actual:{error:String(e)},pass:false});
} finally {server.kill();}
const order=id=>[id[0]==="C"?0:1,parseInt(id.slice(1),10),id];
results.sort((a,b)=>{const x=order(a.id),y=order(b.id);return x[0]-y[0]||x[1]-y[1]||(x[2]<y[2]?-1:1);});
const passed=results.filter(x=>x.pass===true).length, notRun=results.filter(x=>x.notRun).length;
const failed=results.length-passed-notRun;
const report={source,node:process.version,openssl:opensslVersion,platform:process.platform,
  executedUTC:new Date().toISOString(),synthetic:true,externalCaSHA256:expectedCA,
  total:results.length,passed,failed,notRun,results};
if (resultFile) writeFileSync(resultFile,JSON.stringify(report,null,2)+"\n",{flag:"wx"});
console.table(results.map(r=>({ID:r.id,Expected:r.check??r.expected,Actual:r.actual?.status??JSON.stringify(r.actual),Result:r.notRun?"NOT RUN":r.pass?"PASS":"FAIL"})));
console.log("VERSION | "+source.version);
console.log("COMMIT | "+(source.commit??"not a Git checkout")+(source.uncommittedChanges?" + uncommitted changes":""));
if (source.tree) console.log("TREE | "+source.tree);
console.log("PASSED | "+passed+"/"+results.length);
console.log("FAILED | "+failed);
console.log("NOT RUN | "+notRun+(notRun?" | "+results.filter(x=>x.notRun).map(x=>x.id+" "+x.actual.reason).join(", "):""));
rmSync(work,{recursive:true,force:true});
process.exitCode=failed===0?0:1;
