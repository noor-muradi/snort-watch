import ipaddr from "ipaddr.js";

export function isPublicIp(address) {
  if (typeof address !== "string" || !address) return false;
  try {
    return ipaddr.parse(address).range() === "unicast";
  } catch {
    return false;
  }
}

function valueOrNull(value) {
  return typeof value === "string" && value.trim() ? value.trim() : null;
}

export function ipInfoFields(info) {
  const asn = info.asn && typeof info.asn === "object" ? info.asn : {};
  const company = info.company && typeof info.company === "object"
    ? info.company
    : {};
  const org = valueOrNull(info.org);
  const orgParts = org?.match(/^(AS\d+)\s+(.+)$/);

  return [
    { label: "IP address", value: valueOrNull(info.ip) },
    { label: "Location", value: valueOrNull(info.loc) },
    { label: "ASN", value: valueOrNull(asn.asn) ?? orgParts?.[1] ?? null },
    {
      label: "Company",
      value: valueOrNull(company.name) ?? valueOrNull(info.company) ??
        orgParts?.[2] ?? (org && !orgParts ? org : null),
    },
    { label: "AS type", value: valueOrNull(asn.type) },
    { label: "City", value: valueOrNull(info.city) },
    { label: "State", value: valueOrNull(info.region) },
    { label: "Country", value: valueOrNull(info.country) },
  ];
}
