const assert = require("node:assert/strict");
const test = require("node:test");
const src = require("node:fs").readFileSync(__dirname + "/dist/app.js", "utf8");
const describeClient = require("node:vm").runInNewContext(
  src.slice(src.indexOf("function describeClient"), src.indexOf("function activityCell")) + "\ndescribeClient"
);

test("explicit clients, versions and platform hints", () => {
  const phone = describeClient("Shadowrocket/1000 CFNetwork/1000 Darwin/20.0.0 iPhone15,2");
  assert.equal(phone.app, "Shadowrocket 1000");
  assert.equal(phone.os, "iOS");
  assert.equal(phone.model, "iPhone15,2");
  const verge = describeClient("clash-verge/v2.3.0 (macOS 15.1)");
  assert.equal(verge.app, "Clash Verge 2.3.0");
  assert.equal(verge.os, "macOS 15.1");
  assert.equal(describeClient("Mihomo/1.18.1").app, "Mihomo 1.18.1");
  assert.equal(describeClient("Clash.Meta/v1.17").app, "Clash Meta 1.17");
  assert.equal(describeClient("ClashForAndroid/2.5.12").app, "Clash for Android 2.5.12");
});

test("request libraries never identify the underlying app", () => {
  for (const ua of ["python-requests/2.32.4", "Python-urllib/3.8", "Go-http-client/2.0", ""]) {
    const client = describeClient(ua);
    assert.equal(client.library, ua);
    assert.equal(client.app, "");
    assert.equal(client.os, "");
  }
});
