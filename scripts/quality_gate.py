#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Evaluador de Quality Gates DevSecOps (SAST, SCA, IaC, DAST y DefectDojo).
Lee exclusivamente informes REALES generados por Semgrep, Trivy, OWASP ZAP (XML/JSON)
y opcionalmente el resumen consolidado post-triaje de OWASP DefectDojo API v2.
"""

import argparse
import json
import os
import sys
import xml.etree.ElementTree as ET
from typing import Dict, List, Optional


def empty_counts() -> Dict[str, int]:
    return {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}


def parse_semgrep_report(filepath: str) -> Dict[str, int]:
    counts = empty_counts()
    if not filepath or not os.path.exists(filepath):
        return counts
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
        for result in data.get("results", []):
            extra = result.get("extra", {})
            sev = str(extra.get("severity", "WARNING")).upper()
            impact = str(extra.get("metadata", {}).get("impact", "")).upper()
            if sev == "CRITICAL" or impact == "CRITICAL":
                counts["CRITICAL"] += 1
            elif sev == "ERROR":
                counts["HIGH"] += 1
            elif sev == "WARNING":
                counts["MEDIUM"] += 1
            elif sev == "INFO":
                counts["LOW"] += 1
            else:
                counts["INFO"] += 1
    except Exception as exc:
        print(f"[-] Error parseando Semgrep ({filepath}): {exc}")
    return counts


def parse_trivy_report(filepath: str) -> Dict[str, int]:
    counts = empty_counts()
    if not filepath or not os.path.exists(filepath):
        return counts
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
        results = data.get("Results", []) if isinstance(data, dict) else []
        for res in results:
            for vuln in res.get("Vulnerabilities") or []:
                sev = str(vuln.get("Severity", "UNKNOWN")).upper()
                if sev in counts:
                    counts[sev] += 1
            for misconf in res.get("Misconfigurations") or []:
                sev = str(misconf.get("Severity", "UNKNOWN")).upper()
                if sev in counts:
                    counts[sev] += 1
            for secret in res.get("Secrets") or []:
                sev = str(secret.get("Severity", "UNKNOWN")).upper()
                if sev in counts:
                    counts[sev] += 1
    except Exception as exc:
        print(f"[-] Error parseando Trivy ({filepath}): {exc}")
    return counts


def parse_zap_report(filepath: str) -> Dict[str, int]:
    """Soporta informes oficiales de OWASP ZAP tanto en XML (OWASPZAPReport) como en JSON."""
    counts = empty_counts()
    if not filepath or not os.path.exists(filepath):
        return counts
    try:
        if filepath.lower().endswith(".xml"):
            tree = ET.parse(filepath)
            root = tree.getroot()
            for alert in root.findall(".//alertitem"):
                riskcode = (alert.findtext("riskcode") or "0").strip()
                _map_zap_riskcode(riskcode, counts)
        else:
            with open(filepath, "r", encoding="utf-8") as f:
                data = json.load(f)
            for site in data.get("site", []):
                for alert in site.get("alerts", []):
                    riskcode = str(alert.get("riskcode", "0")).strip()
                    _map_zap_riskcode(riskcode, counts)
    except Exception as exc:
        print(f"[-] Error parseando OWASP ZAP ({filepath}): {exc}")
    return counts


def _map_zap_riskcode(riskcode: str, counts: Dict[str, int]) -> None:
    if riskcode == "3":
        counts["HIGH"] += 1
    elif riskcode == "2":
        counts["MEDIUM"] += 1
    elif riskcode == "1":
        counts["LOW"] += 1
    else:
        counts["INFO"] += 1


def parse_defectdojo_active(filepath: str) -> Optional[Dict[str, int]]:
    """Lee el conteo de hallazgos ACTIVOS post-triaje exportado desde OWASP DefectDojo API v2."""
    if not filepath or not os.path.exists(filepath):
        return None
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
        if data.get("source") != "defectdojo_api_v2":
            return None
        active = data.get("summary", {}).get("by_severity_active", {})
        return {
            "CRITICAL": int(active.get("Critical", 0)),
            "HIGH": int(active.get("High", 0)),
            "MEDIUM": int(active.get("Medium", 0)),
            "LOW": int(active.get("Low", 0)),
            "INFO": int(active.get("Info", 0)),
        }
    except Exception as exc:
        print(f"[-] Error parseando resumen DefectDojo ({filepath}): {exc}")
        return None


def load_policy_thresholds(policy_path: str, mode: str) -> Dict[str, int]:
    defaults = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 10}
    if not policy_path or not os.path.exists(policy_path):
        return defaults
    try:
        with open(policy_path, "r", encoding="utf-8") as f:
            policy = json.load(f)
        gate_key = "gate_a_advisory" if mode == "advisory" else "gate_b_blocking"
        thresholds = policy.get("gates", {}).get(gate_key, {}).get("thresholds", {})
        return {
            "CRITICAL": int(thresholds.get("CRITICAL", defaults["CRITICAL"])),
            "HIGH": int(thresholds.get("HIGH", defaults["HIGH"])),
            "MEDIUM": int(thresholds.get("MEDIUM", defaults["MEDIUM"])),
        }
    except Exception as exc:
        print(f"[-] Error leyendo política ({policy_path}): {exc}")
        return defaults


def write_markdown_summary(
    summary_file: str,
    project_name: str,
    mode: str,
    sast: Dict[str, int],
    sca: Dict[str, int],
    iac: Dict[str, int],
    dast: Dict[str, int],
    evaluated: Dict[str, int],
    source_label: str,
    thresholds: Dict[str, int],
    breaches: List[str],
    passed: bool,
) -> None:
    if not summary_file:
        return
    is_advisory = mode == "advisory"
    title = (
        f"Quality Gate A — Modo Aviso ({project_name})"
        if is_advisory
        else f"Quality Gate B — Modo Bloqueante ({project_name})"
    )
    if is_advisory:
        badge = (
            "🟡 **ADVERTENCIA (Modo Aviso — `continue-on-error: true`, Exit Code `1` no bloqueante)**"
            if breaches
            else "🟢 **APROBADO (Exit Code `0`)**"
        )
    else:
        badge = (
            "🟢 **APROBADO — Release autorizada para Producción (Exit Code `0`)**"
            if passed
            else "🔴 **BLOQUEADO — Despliegue a Producción detenido (Exit Code `1`)**"
        )

    lines = [
        f"## 🛡️ {title}",
        "",
        f"- **Estado:** {badge}",
        f"- **Fuente evaluada:** `{source_label}`",
        "",
        "| Herramienta / Capa | Críticas | Altas | Medias | Bajas |",
        "| :--- | :---: | :---: | :---: | :---: |",
        f"| **SAST** (Semgrep) | {sast['CRITICAL']} | {sast['HIGH']} | {sast['MEDIUM']} | {sast['LOW']} |",
        f"| **SCA** (Trivy Deps) | {sca['CRITICAL']} | {sca['HIGH']} | {sca['MEDIUM']} | {sca['LOW']} |",
        f"| **IaC** (Trivy Config) | {iac['CRITICAL']} | {iac['HIGH']} | {iac['MEDIUM']} | {iac['LOW']} |",
    ]
    if not is_advisory:
        lines.append(
            f"| **DAST** (OWASP ZAP) | {dast['CRITICAL']} | {dast['HIGH']} | {dast['MEDIUM']} | {dast['LOW']} |"
        )
    lines.extend(
        [
            f"| **TOTAL EVALUADO** | **{evaluated['CRITICAL']}** | **{evaluated['HIGH']}** | **{evaluated['MEDIUM']}** | **{evaluated['LOW']}** |",
            "",
            "| Severidad | Detectadas | Umbral Permitido | Resultado |",
            "| :--- | :---: | :---: | :---: |",
            f"| **Críticas** | {evaluated['CRITICAL']} | `≤ {thresholds['CRITICAL']}` | {'❌ Superado' if evaluated['CRITICAL'] > thresholds['CRITICAL'] else '✅ OK'} |",
            f"| **Altas** | {evaluated['HIGH']} | `≤ {thresholds['HIGH']}` | {'❌ Superado' if evaluated['HIGH'] > thresholds['HIGH'] else '✅ OK'} |",
            f"| **Medias** | {evaluated['MEDIUM']} | `≤ {thresholds['MEDIUM']}` | {'❌ Superado' if evaluated['MEDIUM'] > thresholds['MEDIUM'] else '✅ OK'} |",
            "",
        ]
    )
    with open(summary_file, "a", encoding="utf-8") as sf:
        sf.write("\n".join(lines) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="DevSecOps Quality Gate Evaluator (Real Reports Only)")
    parser.add_argument("--project", default="DevSecOps Lab", help="Nombre del proyecto")
    parser.add_argument("--mode", choices=["advisory", "blocking"], required=True)
    parser.add_argument("--policy", default="config/quality_gate_policy.json")
    parser.add_argument("--semgrep", default="")
    parser.add_argument("--trivy-sca", default="")
    parser.add_argument("--trivy-iac", default="")
    parser.add_argument("--zap", default="")
    parser.add_argument("--defectdojo", default="", help="JSON consolidado exportado desde DefectDojo API v2")
    parser.add_argument("--critical", type=int, default=None)
    parser.add_argument("--high", type=int, default=None)
    parser.add_argument("--medium", type=int, default=None)
    parser.add_argument("--summary-file", default=os.environ.get("GITHUB_STEP_SUMMARY", ""))
    args = parser.parse_args()

    thresholds = load_policy_thresholds(args.policy, args.mode)
    if args.critical is not None:
        thresholds["CRITICAL"] = args.critical
    if args.high is not None:
        thresholds["HIGH"] = args.high
    if args.medium is not None:
        thresholds["MEDIUM"] = args.medium

    sast = parse_semgrep_report(args.semgrep)
    sca = parse_trivy_report(args.trivy_sca)
    iac = parse_trivy_report(args.trivy_iac)
    dast = parse_zap_report(args.zap)

    dd_active = parse_defectdojo_active(args.defectdojo) if args.mode == "blocking" else None
    if dd_active is not None:
        evaluated = dd_active
        source_label = "OWASP DefectDojo API v2 (hallazgos activos post-triaje y deduplicación)"
    else:
        evaluated = {
            k: sast[k] + sca[k] + iac[k] + dast[k]
            for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        }
        source_label = "Informes reales de escáneres (SAST + SCA + IaC" + (" + DAST)" if args.mode == "blocking" else ")")

    print("=" * 80)
    print(f"  QUALITY GATE ({args.mode.upper()}) — {args.project}")
    print("=" * 80)
    print(f"Fuente evaluada: {source_label}")
    print("-" * 80)
    print(f"{'CAPA / HERRAMIENTA':<26} | {'CRITICAL':<8} | {'HIGH':<6} | {'MEDIUM':<8} | {'LOW':<6}")
    print("-" * 80)
    print(f"{'SAST (Semgrep)':<26} | {sast['CRITICAL']:<8} | {sast['HIGH']:<6} | {sast['MEDIUM']:<8} | {sast['LOW']:<6}")
    print(f"{'SCA (Trivy Deps)':<26} | {sca['CRITICAL']:<8} | {sca['HIGH']:<6} | {sca['MEDIUM']:<8} | {sca['LOW']:<6}")
    print(f"{'IaC (Trivy Config)':<26} | {iac['CRITICAL']:<8} | {iac['HIGH']:<6} | {iac['MEDIUM']:<8} | {iac['LOW']:<6}")
    if args.mode == "blocking":
        print(f"{'DAST (OWASP ZAP)':<26} | {dast['CRITICAL']:<8} | {dast['HIGH']:<6} | {dast['MEDIUM']:<8} | {dast['LOW']:<6}")
    print("-" * 80)
    print(f"{'TOTAL EVALUADO':<26} | {evaluated['CRITICAL']:<8} | {evaluated['HIGH']:<6} | {evaluated['MEDIUM']:<8} | {evaluated['LOW']:<6}")
    print("=" * 80)

    breaches: List[str] = []
    if evaluated["CRITICAL"] > thresholds["CRITICAL"]:
        breaches.append(f"Críticas ({evaluated['CRITICAL']}) > umbral ({thresholds['CRITICAL']})")
    if evaluated["HIGH"] > thresholds["HIGH"]:
        breaches.append(f"Altas ({evaluated['HIGH']}) > umbral ({thresholds['HIGH']})")
    if evaluated["MEDIUM"] > thresholds["MEDIUM"]:
        breaches.append(f"Medias ({evaluated['MEDIUM']}) > umbral ({thresholds['MEDIUM']})")

    if args.mode == "advisory":
        passed = len(breaches) == 0
        write_markdown_summary(
            args.summary_file, args.project, args.mode, sast, sca, iac, dast,
            evaluated, source_label, thresholds, breaches, passed
        )
        if breaches:
            print("[!] MODO AVISO: Umbrales superados -> " + "; ".join(breaches))
            print("[i] Retornando Exit Code 1 para activar el estado de aviso (continue-on-error: true permite continuar a Staging y DAST).")
            sys.exit(1)
        print("[+] MODO AVISO: Sin infracciones de umbral (Exit Code 0).")
        sys.exit(0)

    passed = len(breaches) == 0
    write_markdown_summary(
        args.summary_file, args.project, args.mode, sast, sca, iac, dast,
        evaluated, source_label, thresholds, breaches, passed
    )
    if not passed:
        print("[X] BLOQUEADO: " + "; ".join(breaches))
        print("[!] Despliegue a producción detenido (Exit Code 1).")
        sys.exit(1)

    print("[+] APROBADO: Todos los umbrales cumplidos (Exit Code 0).")
    sys.exit(0)


if __name__ == "__main__":
    main()
