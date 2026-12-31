import assert from "node:assert/strict";
import test from "node:test";
import { ipInfoFields, isPublicIp } from "../src/ip-detail.js";

test("recognizes globally routable IPv4 and IPv6 addresses", () => {
  assert.equal(isPublicIp("8.8.8.8"), true);
  assert.equal(isPublicIp("2606:4700:4700::1111"), true);
  assert.equal(isPublicIp("192.168.1.1"), false);
  assert.equal(isPublicIp("127.0.0.1"), false);
  assert.equal(isPublicIp("not-an-ip"), false);
  assert.equal(isPublicIp(null), false);
});

test("maps IPinfo location and ASN fields for the detail view", () => {
  assert.deepEqual(
    ipInfoFields({
      ip: "8.8.8.8",
      loc: "37.4056,-122.0775",
      org: "AS15169 Google LLC",
      city: "Mountain View",
      region: "California",
      country: "US",
    }),
    [
      { label: "IP address", value: "8.8.8.8" },
      { label: "Location", value: "37.4056,-122.0775" },
      { label: "ASN", value: "AS15169" },
      { label: "Company", value: "Google LLC" },
      { label: "AS type", value: null },
      { label: "City", value: "Mountain View" },
      { label: "State", value: "California" },
      { label: "Country", value: "US" },
    ],
  );

  const fields = ipInfoFields({
    asn: { asn: "AS13335", type: "hosting" },
    company: { name: "Cloudflare, Inc." },
  });
  assert.equal(fields[2].value, "AS13335");
  assert.equal(fields[3].value, "Cloudflare, Inc.");
  assert.equal(fields[4].value, "hosting");
});
