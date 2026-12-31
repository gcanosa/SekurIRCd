// The web chat (web/js/chat.js) in a real browser against a real server: node tests/webchat.mjs
// Needs bin/sekurircd and bin/services, python3, node 22+ and a Chrome or Chromium (CHROME=/path/to/it). Not part of make itest.
// The page's WebSocket always goes to the test server, whatever address the script holds. WEB=dir tests another copy of web/.
import { spawn } from "node:child_process"; import http from "node:http"; import fs from "node:fs"; import os from "node:os"; import path from "node:path"; import readline from "node:readline";

const HERE = import.meta.dirname, WEB = process.env.WEB || path.join(HERE, "../web");
const CHROME = [process.env.CHROME, "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser"].find(f => f && fs.existsSync(f));
if (!CHROME) { console.error("No Chrome found: set CHROME=/path/to/chrome"); process.exit(2); }
const LAB = `
import sys, json
sys.path.insert(0, sys.argv[1])
import harness as h
s = h.Server(cfg={"websocket": {"enabled": True, "bind": "127.0.0.1", "port": 0}, "accounts": {"enabled": True}, "messages": {"history_size": 100},
                  "metadata": {"enabled": True}, "security": {"flood_max_msgs": 20, "flood_window": 1.0}})  # the default flood guard
s.cfg["websocket"]["port"] = s.ws_port
try:
    s.start(); print(json.dumps(s.ws_port), flush=True); sys.stdin.read()
finally:
    s.stop()
`;
const sleep = ms => new Promise(r => setTimeout(r, ms));
const until = async (f, ms = 8000) => { for (const end = Date.now() + ms; Date.now() < end; await sleep(50)) if (await f()) return true; return false; };

const py = spawn("python3", ["-c", LAB, path.join(HERE, "itest")], { stdio: ["pipe", "pipe", "inherit"] });
const port = JSON.parse((await readline.createInterface({ input: py.stdout })[Symbol.asyncIterator]().next()).value);
const site = http.createServer((q, r) => {
  const f = path.join(WEB, new URL(q.url, "http://x").pathname);
  if (!fs.existsSync(f)) return r.writeHead(404).end();
  let b = fs.readFileSync(f);
  if (f.endsWith("chat.js")) b = b.toString().replace(/\}\)\(\);\s*$/, "window.T={bufs:function(){return bufs},active:function(){return active},go:function(n){active=n;draw()},sent:function(){return sent},ws:function(){return ws}};})();");
  r.writeHead(200, { "content-type": { ".html": "text/html", ".js": "text/javascript", ".css": "text/css" }[path.extname(f)] || "application/octet-stream" }).end(b);
}).listen(0, "127.0.0.1"); await new Promise(r => site.on("listening", r));
const profile = fs.mkdtempSync(path.join(os.tmpdir(), "webchat-"));
const chrome = spawn(CHROME, ["--headless", "--remote-debugging-port=0", "--user-data-dir=" + profile, "--no-first-run", "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1", "about:blank"], { stdio: ["ignore", "ignore", "pipe"] });
const cdp = new WebSocket(await new Promise(r => { let s = ""; chrome.stderr.on("data", d => { const m = /ws:\/\/\S+/.exec(s += d); if (m) r(m[0]); }); })); await new Promise(r => cdp.onopen = r);
let id = 0, fails = 0; const wait = new Map();
cdp.onmessage = e => {
  const m = JSON.parse(e.data);
  if (m.id) { const [ok, no] = wait.get(m.id); wait.delete(m.id); m.error ? no(new Error(m.error.message)) : ok(m.result); }
  else if (m.method === "Runtime.exceptionThrown") check("no error in the page: " + m.params.exceptionDetails.exception?.description, false);
};
const call = (method, params = {}, sessionId) => new Promise((a, b) => { wait.set(++id, [a, b]); cdp.send(JSON.stringify({ id, method, params, sessionId })); });
function check(what, ok, got) { console.log((ok ? "PASS " : "FAIL ") + what + (ok || got === undefined ? "" : "\n     got " + JSON.stringify(got))); if (!ok) fails++; }

async function chat(nick, chans) { // a browser of its own (separate storage), connected
  const { browserContextId } = await call("Target.createBrowserContext"), { targetId } = await call("Target.createTarget", { url: "about:blank", browserContextId });
  const { sessionId } = await call("Target.attachToTarget", { targetId, flatten: true }), c = (m, p) => call(m, p, sessionId);
  await c("Page.enable"); await c("Runtime.enable");
  await c("Page.addScriptToEvaluateOnNewDocument", { source: `(()=>{const R=WebSocket;window.out=[];window.WebSocket=function(){const w=new R("ws://127.0.0.1:${port}"),s=w.send.bind(w);w.send=l=>{out.push(l);s(l)};return w}})()` });
  const ev = async x => { const r = await c("Runtime.evaluate", { expression: x, returnByValue: true, userGesture: true }); if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description); return r.result.value; };
  const p = { ev,
    lines: n => ev(`(T.bufs()[${JSON.stringify(n)}]||{lines:[]}).lines.map(l=>l.text)`), tabs: () => ev("Object.keys(T.bufs()).join(' ')"), go: n => ev(`T.go(${JSON.stringify(n)})`), active: () => ev("T.active()"),
    type: t => ev(`(()=>{const n=out.length;document.getElementById("input").value=${JSON.stringify(t)};document.getElementById("send").requestSubmit();return out.slice(n)})()`) }; // what it sent at once
  await c("Page.navigate", { url: `http://127.0.0.1:${site.address().port}/chat.html` });
  await until(() => ev("!!window.T").catch(() => false));
  await ev(`document.getElementById("nick").value=${JSON.stringify(nick)};document.getElementById("chan").value=${JSON.stringify(chans.join(" "))};document.getElementById("connect").requestSubmit()`);
  await until(async () => (await p.tabs()).split(" ").length > chans.length);
  return p;
}

try {
  const op = await chat("olive", ["#lab"]), al = await chat("alice", ["#lab", "#c1", "#c2", "#c3", "#c4", "#c5", "#c6", "#c7", "#c8", "#c9"]);
  await sleep(3500);
  check("ten channels at once are not a flood", !(await al.lines("*")).some(l => /Flood/.test(l)), (await al.lines("*")).slice(-2));

  await al.go("#lab");
  const paste = text => `(()=>{const dt=new DataTransfer();dt.setData("text",${JSON.stringify(text)});document.getElementById("input").dispatchEvent(new ClipboardEvent("paste",{clipboardData:dt,cancelable:true}));document.querySelector('dialog[open] [value="send"]').click()})()`;
  await al.ev(paste(Array(24).fill("}").join("\n")));
  check("a 24-line paste arrives as one message", await until(async () => (await op.lines("#lab")).some(l => l.split("\n").length === 24), 5000), (await op.lines("#lab")).slice(-2));

  await sleep(3000);
  const long = "a line of nine hundred characters € ".repeat(25) + "ends";
  await al.ev(paste("first\n" + long));
  check("a pasted line too long for one IRC line arrives whole", await until(async () => (await op.lines("#lab")).includes("first\n" + long), 5000), (await op.lines("#lab")).slice(-2));

  await sleep(1100);
  const status = (await al.lines("*")).length;
  await op.ev(`for(let i=0;i<8;i++){T.ws().send("MODE #lab +vt alice");T.ws().send("MODE #lab -vt alice")}`);
  await sleep(2500);
  check("an op changing modes quickly does not drop the others", (await al.lines("*")).length === status, (await al.lines("*")).slice(status));

  const sends = async (typed, want) => { const got = (await al.type(typed)).filter(l => !/^(NAMES|MODE|WHO|CHATHISTORY|METADATA) \S+( GET avatar)?$/.test(l) || l === want); check(typed + "  ->  " + (want || "nothing"), got.join("\n") === (want || ""), got); await sleep(120); await al.go("#lab"); };
  await sends("/ban ~a:bob", "MODE #lab +b ~a:bob");
  await sends("/ban 10.0.0.0/8", "MODE #lab +b 10.0.0.0/8");
  await sends("/op  olive", "MODE #lab +o olive");
  await sends("/mode b", "MODE #lab b");
  await sends("/who", "WHO #lab");
  await sends("/names", "NAMES #lab");
  await sends("/topic :", "TOPIC #lab :");
  await sends("/invite  olive", "INVITE olive #lab");
  await sends("/ctcp olive", "");
  await sends("/ ", "");
  await sends("/msg @#lab hi", "PRIVMSG @#lab :hi");
  await sends("/msg olive,alice hi", "PRIVMSG olive :hi\nPRIVMSG alice :hi");
  await sends("/ns help", "PRIVMSG NickServ :help");
  await sends("/hs help", "PRIVMSG HostServ :help");
  await sends("/bs help", "PRIVMSG BotServ :help");
  check("no tab for @#lab or for a list of names", !/@#lab|,/.test(await al.tabs()), await al.tabs());
  check("/names shows the names", (await al.lines("#lab")).some(l => /^Users in #lab: .*olive/.test(l)), (await al.lines("#lab")).slice(-4));

  await al.type("/away brb"); await sleep(300);
  check("a message clears away", (await al.type("back")).includes("AWAY"));
  await al.type("/query NickServ IDENTIFY hunter22"); await al.type("/register * * hunter22"); await al.type("/query NickServ"); await al.type("IDENTIFY hunter22");
  check("passwords are not kept for the Up arrow", !/hunter22/.test(await al.ev("T.sent().join()")), await al.ev("T.sent().slice(-4)"));

  await op.type("/join #key"); await sleep(200); await op.type("/mode +k sesame"); await op.type("/join #inv"); await sleep(200); await al.type("/join #key sesame"); await al.type("/join #inv"); await sleep(1500);
  await op.go("#inv"); await op.type("/mode +i"); await al.go("#c5"); await sleep(1200);
  await al.ev("T.ws().close()"); await sleep(200);
  await al.type("typed while offline");
  check("what could not be sent is back in the box", await al.ev("document.getElementById('input').value") === "typed while offline");
  await until(async () => (await al.ev("T.ws().readyState")) === 1, 6000); await sleep(3500);
  check("a channel with a key is rejoined", await al.ev("!!T.bufs()['#key'].on && 'olive' in T.bufs()['#key'].users"));
  check("the open tab stays open after a reconnect", await al.active() === "#c5", await al.active());
  await al.go("#inv"); await al.type("/close"); await sleep(300);
  check("the tab of a channel that refused us can be closed", !/#inv/.test(await al.tabs()), await al.tabs());
} catch (e) { check(e.stack, false); } finally {
  cdp.close(); chrome.kill(); site.close(); site.closeAllConnections(); py.stdin.end();
  await new Promise(r => py.exitCode === null ? py.on("exit", r) : r()); await sleep(200); fs.rmSync(profile, { recursive: true, force: true, maxRetries: 5 });
}
console.log(fails ? `\n${fails} failed` : "\nall passed"); process.exit(fails ? 1 : 0);
