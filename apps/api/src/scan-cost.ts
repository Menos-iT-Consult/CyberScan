export function getScanCost(type: string): number | null {
  switch (type) {
    case "DNS":
    case "EMAIL_SECURITY":
    case "RDAP_ASN":
    case "FILE_SCAN":
      return 1;
    case "TLS_HEADERS":
    case "ARCHIVE_URLS":
      return 2;
    case "WEB_SECURITY":
      return 3;
    default:
      return null;
  }
}
