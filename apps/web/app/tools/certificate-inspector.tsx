"use client";

import "reflect-metadata";
import { useState } from "react";
import { Fingerprint, ShieldCheck } from "lucide-react";
import { SubjectAlternativeNameExtension, X509Certificate } from "@peculiar/x509";

const MAX_PEM_LENGTH = 100_000;

type CertificateDetails = {
  subject: string;
  issuer: string;
  serialNumber: string;
  notBefore: string;
  notAfter: string;
  status: string;
  signatureAlgorithm: string;
  fingerprint: string;
  names: string[];
};

function hex(bytes: ArrayBuffer): string {
  return Array.from(new Uint8Array(bytes), (byte) => byte.toString(16).padStart(2, "0").toUpperCase()).join(":");
}

export default function CertificateInspector() {
  const [pem, setPem] = useState("");
  const [certificate, setCertificate] = useState<CertificateDetails | null>(null);
  const [error, setError] = useState("");

  async function inspect() {
    setCertificate(null);
    setError("");
    try {
      if (pem.length > MAX_PEM_LENGTH) throw new Error("Certificate input must be smaller than 100 KB.");
      const cert = new X509Certificate(pem.trim());
      const now = Date.now();
      const status = now < cert.notBefore.getTime()
        ? "Not yet valid"
        : now > cert.notAfter.getTime()
          ? "Expired"
          : "Within validity dates";
      const sans = cert.getExtension(SubjectAlternativeNameExtension)?.names.items.map((name) => `${name.type}: ${name.value}`) ?? [];
      setCertificate({
        subject: cert.subject,
        issuer: cert.issuer,
        serialNumber: cert.serialNumber,
        notBefore: cert.notBefore.toISOString(),
        notAfter: cert.notAfter.toISOString(),
        status,
        signatureAlgorithm: cert.signatureAlgorithm.name,
        fingerprint: hex(await crypto.subtle.digest("SHA-256", cert.rawData)),
        names: sans,
      });
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not parse this X.509 certificate.");
    }
  }

  return (
    <div>
      <div className="mb-3 flex items-center gap-2"><ShieldCheck size={17} className="text-gray-400"/><h2 className="text-sm font-medium">PEM certificate inspector</h2></div>
      <p className="mb-4 text-xs text-gray-400">Inspect a public certificate locally. This parses certificate fields only; it does not validate trust or a certificate chain.</p>
      <label htmlFor="certificate-pem-input" className="mb-2 block text-xs text-gray-400">PEM certificate</label>
      <textarea id="certificate-pem-input" value={pem} onChange={(event) => { setPem(event.target.value); setCertificate(null); setError(""); }} maxLength={MAX_PEM_LENGTH} rows={7} spellCheck={false} className="w-full resize-y rounded-md border border-line bg-ink p-3 font-mono text-xs leading-6 outline-none focus:border-amber" placeholder="-----BEGIN CERTIFICATE-----"/>
      <button type="button" onClick={() => void inspect()} className="mt-4 rounded-md bg-amber px-4 py-2 text-sm font-medium text-amber-contrast hover:bg-amber-hover">Inspect locally</button>
      {error && <p role="alert" className="mt-4 rounded-md border border-rose-400/30 p-3 text-sm text-rose-400">{error}</p>}
      {certificate && <div className="mt-5 space-y-3">
        <p className={`flex items-center gap-2 rounded-md border p-3 text-sm ${certificate.status === "Within validity dates" ? "border-emerald/30 text-emerald" : "border-amber/30 text-amber"}`}><Fingerprint size={15}/>{certificate.status}</p>
        <dl className="grid gap-3 sm:grid-cols-2">{([
          ["Subject", certificate.subject], ["Issuer", certificate.issuer], ["Serial number", certificate.serialNumber],
          ["Valid from", certificate.notBefore], ["Valid until", certificate.notAfter], ["Signature algorithm", certificate.signatureAlgorithm],
          ["SHA-256 fingerprint", certificate.fingerprint],
        ] as const).map(([label, value]) => <div key={label} className="rounded-md border border-line bg-ink p-3"><dt className="text-xs text-gray-500">{label}</dt><dd className="mt-1 break-all font-mono text-xs">{value}</dd></div>)}</dl>
        <div className="rounded-md border border-line bg-ink p-3"><h3 className="text-xs text-gray-500">Subject alternative names</h3>{certificate.names.length ? <ul className="mt-2 space-y-1 font-mono text-xs">{certificate.names.map((name) => <li key={name}>{name}</li>)}</ul> : <p className="mt-2 text-xs text-gray-500">No SAN extension found.</p>}</div>
      </div>}
    </div>
  );
}
