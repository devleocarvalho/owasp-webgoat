#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Cliente REAL para OWASP DefectDojo API REST v2 (cero mocks, solo stdlib Python).
Importa informes reales de Semgrep (JSON), Trivy SCA (JSON), Trivy IaC (JSON) y
OWASP ZAP (XML nativo o JSON convertido a XML), ejecuta triaje documentado vía API
y exporta métricas consolidadas para retroalimentar el Quality Gate B.
"""

import argparse
import datetime
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Tuple


def _zap_json_to_xml_bytes(zap_data: Dict[str, Any]) -> bytes:
    """Convierte un informe JSON real de OWASP ZAP al formato XML esperado por DefectDojo."""
    root = ET.Element(
        "OWASPZAPReport",
        attrib={
            "version": str(zap_data.get("@version", "2.17.0")),
            "generated": str(zap_data.get("@generated", time.strftime("%a, %d %b %Y %H:%M:%S"))),
        },
    )
    for site in zap_data.get("site", []):
        site_el = ET.SubElement(
            root,
            "site",
            attrib={
                "name": str(site.get("@name", "")),
                "host": str(site.get("@host", "")),
                "port": str(site.get("@port", "")),
                "ssl": str(site.get("@ssl", "false")),
            },
        )
        alerts_el = ET.SubElement(site_el, "alerts")
        for alert in site.get("alerts", []):
            item = ET.SubElement(alerts_el, "alertitem")
            for tag in (
                "pluginid", "alert", "name", "riskcode", "confidence",
                "riskdesc", "desc", "solution", "reference", "cweid", "wascid",
            ):
                child = ET.SubElement(item, tag)
                child.text = str(alert.get(tag, ""))
            instances = alert.get("instances", [])
            ET.SubElement(item, "count").text = str(len(instances) or 1)
            instances_el = ET.SubElement(item, "instances")
            for inst in instances:
                inst_el = ET.SubElement(instances_el, "instance")
                for field in ("uri", "method", "param", "attack", "evidence"):
                    if field in inst:
                        el = ET.SubElement(inst_el, field)
                        el.text = str(inst.get(field, ""))
    return b'<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(root, encoding="utf-8")


def _encode_multipart(
    fields: Dict[str, str],
    file_field: str,
    filename: str,
    file_bytes: bytes,
    content_type: str,
) -> Tuple[bytes, str]:
    boundary = f"----DefectDojoBoundary{uuid.uuid4().hex}"
    crlf = b"\r\n"
    parts: List[bytes] = []
    for k, v in fields.items():
        parts.extend([
            f"--{boundary}".encode("utf-8"),
            f'Content-Disposition: form-data; name="{k}"'.encode("utf-8"),
            b"",
            str(v).encode("utf-8"),
        ])
    parts.extend([
        f"--{boundary}".encode("utf-8"),
        f'Content-Disposition: form-data; name="{file_field}"; filename="{filename}"'.encode("utf-8"),
        f"Content-Type: {content_type}".encode("utf-8"),
        b"",
        file_bytes,
        f"--{boundary}--".encode("utf-8"),
        b"",
    ])
    return crlf.join(parts), f"multipart/form-data; boundary={boundary}"


class DefectDojoClient:
    def __init__(self, base_url: str, api_key: str, timeout: int = 30):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key.strip()
        self.timeout = timeout

    def _headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        h = {
            "Authorization": f"Token {self.api_key}",
            "Accept": "application/json",
            "User-Agent": "DevSecOps-PAI4-Client/2.0",
        }
        if extra:
            h.update(extra)
        return h

    def _request_json(
        self,
        method: str,
        endpoint: str,
        payload: Optional[Dict[str, Any]] = None,
        params: Optional[Dict[str, Any]] = None,
    ) -> Any:
        url = f"{self.base_url}{endpoint}"
        if params:
            url = f"{url}?{urllib.parse.urlencode(params)}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        extra = {"Content-Type": "application/json"} if payload is not None else None
        req = urllib.request.Request(url, data=data, headers=self._headers(extra), method=method)
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw) if raw.strip() else {}

    def _upload_multipart(
        self,
        endpoint: str,
        fields: Dict[str, str],
        filepath: str,
        override_name: Optional[str] = None,
        override_bytes: Optional[bytes] = None,
        content_type: str = "application/json",
    ) -> Any:
        file_bytes = override_bytes if override_bytes is not None else open(filepath, "rb").read()
        body, ct = _encode_multipart(
            fields, "file", override_name or os.path.basename(filepath), file_bytes, content_type
        )
        req = urllib.request.Request(
            f"{self.base_url}{endpoint}",
            data=body,
            headers=self._headers({"Content-Type": ct}),
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw) if raw.strip() else {}

    def ensure_product_type(self, name: str = "Web Applications") -> int:
        res = self._request_json("GET", "/api/v2/product_types/", params={"name": name})
        if res.get("results"):
            return int(res["results"][0]["id"])
        created = self._request_json(
            "POST", "/api/v2/product_types/", payload={"name": name, "description": "Aplicaciones Web DevSecOps"}
        )
        return int(created["id"])

    def ensure_product(self, product_name: str) -> int:
        res = self._request_json("GET", "/api/v2/products/", params={"name": product_name})
        for p in res.get("results", []):
            if p.get("name") == product_name:
                return int(p["id"])
        pt_id = self.ensure_product_type()
        created = self._request_json(
            "POST",
            "/api/v2/products/",
            payload={
                "name": product_name,
                "description": f"Producto DevSecOps gestionado por CI/CD ({product_name})",
                "prod_type": pt_id,
            },
        )
        return int(created["id"])

    def ensure_engagement(self, product_id: int, engagement_name: str) -> int:
        res = self._request_json(
            "GET", "/api/v2/engagements/", params={"product": product_id, "name": engagement_name}
        )
        for e in res.get("results", []):
            if e.get("name") == engagement_name:
                return int(e["id"])
        today = datetime.date.today()
        created = self._request_json(
            "POST",
            "/api/v2/engagements/",
            payload={
                "name": engagement_name,
                "product": product_id,
                "target_start": today.isoformat(),
                "target_end": (today + datetime.timedelta(days=30)).isoformat(),
                "engagement_type": "CI/CD",
                "status": "In Progress",
                "deduplication_on_engagement": True,
                "description": "Importación automática desde GitHub Actions (SAST, SCA, IaC, DAST)",
            },
        )
        return int(created["id"])

    def import_scan(
        self,
        engagement_id: int,
        product_name: str,
        engagement_name: str,
        scan_type: str,
        filepath: str,
        test_title: str,
    ) -> Dict[str, Any]:
        fields = {
            "engagement": str(engagement_id),
            "product_name": product_name,
            "engagement_name": engagement_name,
            "auto_create_context": "true",
            "scan_type": scan_type,
            "test_title": test_title,
            "active": "true",
            "verified": "false",
            "deduplication_on_engagement": "true",
            "close_old_findings": "true",
            "scan_date": datetime.date.today().isoformat(),
        }
        is_zap = scan_type == "ZAP Scan"
        override_name = None
        override_bytes = None
        content_type = "application/json"
        if is_zap:
            content_type = "application/xml"
            if not filepath.lower().endswith(".xml"):
                with open(filepath, "r", encoding="utf-8") as f:
                    override_bytes = _zap_json_to_xml_bytes(json.load(f))
                override_name = "zap_report.xml"

        try:
            return self._upload_multipart(
                "/api/v2/reimport-scan/", fields, filepath, override_name, override_bytes, content_type
            )
        except urllib.error.HTTPError as exc:
            if exc.code in (400, 404):
                import_fields = {k: v for k, v in fields.items() if k != "auto_create_context"}
                return self._upload_multipart(
                    "/api/v2/import-scan/", import_fields, filepath, override_name, override_bytes, content_type
                )
            raise

    def list_findings(self, engagement_id: int, limit: int = 1000) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        offset = 0
        while True:
            res = self._request_json(
                "GET",
                "/api/v2/findings/",
                params={"test__engagement": engagement_id, "limit": limit, "offset": offset},
            )
            batch = res.get("results", [])
            findings.extend(batch)
            if not res.get("next") or not batch:
                break
            offset += len(batch)
        return findings

    def patch_finding(self, finding_id: int, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self._request_json("PATCH", f"/api/v2/findings/{finding_id}/", payload=payload)

    def add_note(self, finding_id: int, entry: str) -> Dict[str, Any]:
        return self._request_json("POST", f"/api/v2/findings/{finding_id}/notes/", payload={"entry": entry})


def summarize(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    total = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    active = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    fp = mitigated = duplicates = 0
    for f in findings:
        sev = str(f.get("severity", "Info")).capitalize()
        if sev not in total:
            sev = "Info"
        total[sev] += 1
        if f.get("duplicate"):
            duplicates += 1
        elif f.get("false_p"):
            fp += 1
        elif f.get("is_mitigated"):
            mitigated += 1
        elif f.get("active", True):
            active[sev] += 1
    return {
        "total_findings": len(findings),
        "by_severity_total": total,
        "by_severity_active": active,
        "false_positives": fp,
        "mitigated": mitigated,
        "duplicates": duplicates,
    }


def write_summary(product: str, engagement: str, url: str, summary: Dict[str, Any]) -> None:
    sf = os.environ.get("GITHUB_STEP_SUMMARY", "")
    if not sf:
        return
    tot = summary["by_severity_total"]
    act = summary["by_severity_active"]
    lines = [
        "## 🗼 OWASP DefectDojo — Centralización API REST v2 (Real)",
        "",
        f"- **Instancia:** `{url}`",
        f"- **Producto:** `{product}` · **Engagement:** `{engagement}`",
        f"- **Total:** {summary['total_findings']} · **Activas:** {sum(act.values())} · **Falsos Positivos:** {summary['false_positives']} · **Mitigadas:** {summary['mitigated']} · **Duplicados:** {summary['duplicates']}",
        "",
        "| Severidad | Registradas | Activas (post-triaje) |",
        "| :--- | :---: | :---: |",
        f"| 🔴 Críticas | {tot['Critical']} | {act['Critical']} |",
        f"| 🟠 Altas | {tot['High']} | {act['High']} |",
        f"| 🟡 Medias | {tot['Medium']} | {act['Medium']} |",
        f"| 🔵 Bajas | {tot['Low']} | {act['Low']} |",
        f"| ⚪ Informativas | {tot['Info']} | {act['Info']} |",
        "",
    ]
    with open(sf, "a", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Real OWASP DefectDojo API v2 Importer (No Mocks)")
    parser.add_argument("--action", choices=["import", "triage", "export"], required=True)
    parser.add_argument("--url", default=os.environ.get("DEFECTDOJO_URL", ""))
    parser.add_argument("--api-key", default=os.environ.get("DEFECTDOJO_API_KEY", ""))
    parser.add_argument("--product", default=os.environ.get("PRODUCT_NAME", "INSEGUS Microservice"))
    parser.add_argument("--engagement", default=os.environ.get("ENGAGEMENT_NAME", "DevSecOps CI/CD Pipeline"))
    parser.add_argument("--semgrep", default="")
    parser.add_argument("--trivy-sca", default="")
    parser.add_argument("--trivy-iac", default="")
    parser.add_argument("--zap", default="")
    parser.add_argument("--fp-keyword", default="cors", help="Palabra clave para marcar Falso Positivo documentado")
    parser.add_argument(
        "--fp-reason",
        default="Falso Positivo justificado: servicio interno sin cookies de sesión (autenticación Bearer JWT).",
    )
    parser.add_argument("--output", default="evidencias/defectdojo/defectdojo_consolidated.json")
    parser.add_argument("--strict", action="store_true", help="Falla con exit 1 si DefectDojo no está configurado o accesible")
    args = parser.parse_args()

    if not args.url.strip() or not args.api_key.strip():
        msg = (
            "[!] DEFECTDOJO_URL o DEFECTDOJO_API_KEY no están configurados como secretos.\n"
            "    Configúralos en GitHub -> Settings -> Secrets and variables -> Actions\n"
            "    para activar la importación automática real en OWASP DefectDojo (cero mocks)."
        )
        print(msg)
        sf = os.environ.get("GITHUB_STEP_SUMMARY", "")
        if sf and args.action == "export":
            with open(sf, "a", encoding="utf-8") as f:
                f.write(
                    "## 🗼 OWASP DefectDojo — Pendiente de configurar Secrets\n\n"
                    "> ⚠️ Define `DEFECTDOJO_URL` y `DEFECTDOJO_API_KEY` en GitHub Actions Secrets "
                    "para sincronizar los informes con tu instancia real de OWASP DefectDojo.\n\n"
                )
        sys.exit(1 if args.strict else 0)

    client = DefectDojoClient(args.url, args.api_key)
    try:
        product_id = client.ensure_product(args.product)
        engagement_id = client.ensure_engagement(product_id, args.engagement)

        if args.action == "import":
            scans = [
                ("SAST", "Semgrep JSON Report", "SAST - Semgrep", args.semgrep),
                ("SCA", "Trivy Scan", "SCA - Trivy Dependencies", args.trivy_sca),
                ("IaC", "Trivy Scan", "IaC - Trivy Config", args.trivy_iac),
                ("DAST", "ZAP Scan", "DAST - OWASP ZAP", args.zap),
            ]
            for label, scan_type, title, path in scans:
                if path and os.path.exists(path):
                    resp = client.import_scan(
                        engagement_id, args.product, args.engagement, scan_type, path, title
                    )
                    print(f"[+] {label} importado en DefectDojo (Test ID: {resp.get('test', 'N/A')}) <- {path}")
                else:
                    print(f"[-] Reporte {label} no encontrado: {path}")

        elif args.action == "triage":
            findings = client.list_findings(engagement_id)
            kw = args.fp_keyword.lower().strip()
            marked = 0
            for f in findings:
                text = f"{f.get('title', '')} {f.get('description', '')}".lower()
                if kw and kw in text and not f.get("false_p"):
                    fid = int(f["id"])
                    client.patch_finding(fid, {"false_p": True, "active": False, "verified": False})
                    try:
                        client.add_note(fid, f"Triaje automático documentado: {args.fp_reason}")
                    except Exception:
                        pass
                    print(f"[+] Hallazgo #{fid} ('{f.get('title')}') marcado como False Positive vía API v2.")
                    marked += 1
            if marked:
                print(f"[+] Triaje completado: {marked} hallazgo(s) marcados como False Positive para '{kw}'.")
            else:
                print(f"[i] Ningún hallazgo nuevo pendiente de marcar como False Positive para '{kw}'.")

        elif args.action == "export":
            findings = client.list_findings(engagement_id)
            summary = summarize(findings)
            os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
            with open(args.output, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "source": "defectdojo_api_v2",
                        "defectdojo_url": client.base_url,
                        "product": {"id": product_id, "name": args.product},
                        "engagement": {"id": engagement_id, "name": args.engagement},
                        "exported_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        "summary": summary,
                        "findings_count": len(findings),
                    },
                    f,
                    indent=2,
                    ensure_ascii=False,
                )
            print(f"[+] Resumen consolidado exportado desde DefectDojo API v2 -> {args.output}")
            write_summary(args.product, args.engagement, client.base_url, summary)

    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError) as exc:
        print(f"[-] Error conectando con OWASP DefectDojo ({args.url}): {exc}")
        print(f"::warning title=DefectDojo API v2::Error conectando con OWASP DefectDojo ({args.url}): {exc}")
        sf = os.environ.get("GITHUB_STEP_SUMMARY", "")
        if sf and args.action == "export":
            with open(sf, "a", encoding="utf-8") as f:
                f.write(
                    "## 🗼 OWASP DefectDojo — Error de conexión API v2\n\n"
                    f"> ⚠️ No se pudo conectar con `{args.url}` (`{exc}`). "
                    "El Quality Gate B evaluará los informes reales de los escáneres.\n\n"
                )
        sys.exit(1 if args.strict else 0)


if __name__ == "__main__":
    main()
