#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Evaluador de Quality Gates DevSecOps Multi-Gate y Security Scorecard (NodeGoat).
Soporta:
  - Gate A: Advisory Pre-Staging (SAST Semgrep, SCA Trivy, IaC Trivy, Secrets Trivy)
  - Gate B: Advisory DAST (OWASP ZAP dinámico contra NodeGoat + MongoDB)
  - Gate C: Blocking Compliance & Security Scorecard (DefectDojo API v2 + SLA + Scorecard A-F)
"""

import argparse
import json
import os
import sys
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Tuple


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


def parse_trivy_secrets(filepath: str) -> Dict[str, int]:
    """Parseador específico para escaneos de secretos y credenciales hardcodeadas de Trivy."""
    counts = empty_counts()
    if not filepath or not os.path.exists(filepath):
        return counts
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
        results = data.get("Results", []) if isinstance(data, dict) else []
        for res in results:
            for secret in res.get("Secrets") or []:
                sev = str(secret.get("Severity", "UNKNOWN")).upper()
                if sev in counts:
                    counts[sev] += 1
                else:
                    counts["HIGH"] += 1
    except Exception as exc:
        print(f"[-] Error parseando Secretos Trivy ({filepath}): {exc}")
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


def parse_defectdojo_active(filepath: str) -> Optional[Dict[str, Any]]:
    """Lee el conteo de hallazgos ACTIVOS y métricas de SLA exportadas desde OWASP DefectDojo API v2."""
    if not filepath or not os.path.exists(filepath):
        return None
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
        if data.get("source") != "defectdojo_api_v2":
            return None
        summary = data.get("summary", {})
        active = summary.get("by_severity_active", {})
        sla = summary.get("sla_metrics", {})
        return {
            "counts": {
                "CRITICAL": int(active.get("Critical", 0)),
                "HIGH": int(active.get("High", 0)),
                "MEDIUM": int(active.get("Medium", 0)),
                "LOW": int(active.get("Low", 0)),
                "INFO": int(active.get("Info", 0)),
            },
            "sla_breached": int(sla.get("breached", 0)),
            "sla_warning": int(sla.get("warning", 0)),
            "sla_on_time": int(sla.get("on_time", 0)),
            "overdue_findings": sla.get("overdue_findings", []),
        }
    except Exception as exc:
        print(f"[-] Error parseando resumen DefectDojo ({filepath}): {exc}")
        return None


def calculate_scorecard(
    evaluated: Dict[str, int],
    sla_breached: int,
    weights: Dict[str, int],
) -> Tuple[int, str, List[str]]:
    """
    Calcula el Security Scorecard de 0 a 100 puntos y su Calificación (A, B, C, D, F).
    Fórmula de penalización:
      Penalties = 35*Crit + 15*High + 5*Med + 1*Low + 20*OverdueSLA
      Score = max(0, 100 - Penalties)
    """
    penalties = 0
    breakdown = []

    crit_pen = evaluated.get("CRITICAL", 0) * weights.get("CRITICAL", 35)
    if crit_pen > 0:
        penalties += crit_pen
        breakdown.append(f"-{crit_pen} pts ({evaluated['CRITICAL']} Críticas x {weights.get('CRITICAL', 35)})")

    high_pen = evaluated.get("HIGH", 0) * weights.get("HIGH", 15)
    if high_pen > 0:
        penalties += high_pen
        breakdown.append(f"-{high_pen} pts ({evaluated['HIGH']} Altas x {weights.get('HIGH', 15)})")

    med_pen = evaluated.get("MEDIUM", 0) * weights.get("MEDIUM", 5)
    if med_pen > 0:
        penalties += med_pen
        breakdown.append(f"-{med_pen} pts ({evaluated['MEDIUM']} Medias x {weights.get('MEDIUM', 5)})")

    low_pen = evaluated.get("LOW", 0) * weights.get("LOW", 1)
    if low_pen > 0:
        penalties += low_pen
        breakdown.append(f"-{low_pen} pts ({evaluated['LOW']} Bajas x {weights.get('LOW', 1)})")

    if sla_breached > 0:
        sla_pen = sla_breached * 20
        penalties += sla_pen
        breakdown.append(f"-{sla_pen} pts ({sla_breached} SLAs Vencidos x 20)")

    score = max(0, 100 - penalties)

    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"

    return score, grade, breakdown


def load_policy(policy_path: str, gate_key: str) -> Tuple[Dict[str, int], Dict[str, Any]]:
    defaults = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 10}
    scorecard_cfg = {
        "enabled": True,
        "min_grade_passing": "C",
        "weights": {"CRITICAL": 35, "HIGH": 15, "MEDIUM": 5, "LOW": 1},
    }
    if not policy_path or not os.path.exists(policy_path):
        return defaults, scorecard_cfg
    try:
        with open(policy_path, "r", encoding="utf-8") as f:
            policy = json.load(f)
        scorecard_cfg = policy.get("scorecard", scorecard_cfg)
        thresholds = policy.get("gates", {}).get(gate_key, {}).get("thresholds", {})
        return {
            "CRITICAL": int(thresholds.get("CRITICAL", defaults["CRITICAL"])),
            "HIGH": int(thresholds.get("HIGH", defaults["HIGH"])),
            "MEDIUM": int(thresholds.get("MEDIUM", defaults["MEDIUM"])),
        }, scorecard_cfg
    except Exception as exc:
        print(f"[-] Error leyendo política ({policy_path}): {exc}")
        return defaults, scorecard_cfg


def write_markdown_summary(
    summary_file: str,
    project_name: str,
    gate_name: str,
    mode: str,
    sast: Dict[str, int],
    sca: Dict[str, int],
    iac: Dict[str, int],
    sec: Dict[str, int],
    img: Dict[str, int],
    dast: Dict[str, int],
    evaluated: Dict[str, int],
    source_label: str,
    thresholds: Dict[str, int],
    breaches: List[str],
    passed: bool,
    score: Optional[int] = None,
    grade: Optional[str] = None,
    min_grade: Optional[str] = None,
    score_breakdown: Optional[List[str]] = None,
    sla_breached: int = 0,
    sbom_components: int = 0,
) -> None:
    if not summary_file:
        return

    if gate_name == "gate_a_advisory":
        title = f"Quality Gate A — Aviso Pre-Staging ({project_name})"
        badge = (
            "🟡 **ADVERTENCIA (Modo Aviso — `continue-on-error: true`, Hallazgos detectados antes de Staging)**"
            if breaches
            else "🟢 **APROBADO (Exit Code `0`)**"
        )
    elif gate_name == "gate_b_dast_advisory":
        title = f"Quality Gate B — Aviso DAST Dinámico ({project_name})"
        badge = (
            "🟡 **ADVERTENCIA (Modo Aviso — `continue-on-error: true`, Alertas ZAP contra NodeGoat+MongoDB)**"
            if breaches
            else "🟢 **APROBADO (Exit Code `0`)**"
        )
    else:
        title = f"Quality Gate C — Bloqueante de Cumplimiento & Scorecard ({project_name})"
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
    ]

    if gate_name == "gate_a_advisory":
        lines.extend([
            f"| **SAST** (Semgrep) | {sast['CRITICAL']} | {sast['HIGH']} | {sast['MEDIUM']} | {sast['LOW']} |",
            f"| **SCA** (Trivy Deps) | {sca['CRITICAL']} | {sca['HIGH']} | {sca['MEDIUM']} | {sca['LOW']} |",
            f"| **IaC** (Trivy Config) | {iac['CRITICAL']} | {iac['HIGH']} | {iac['MEDIUM']} | {iac['LOW']} |",
            f"| **Secrets** (Trivy Secrets) | {sec['CRITICAL']} | {sec['HIGH']} | {sec['MEDIUM']} | {sec['LOW']} |",
            f"| **Container Image** (Trivy Image) | {img['CRITICAL']} | {img['HIGH']} | {img['MEDIUM']} | {img['LOW']} |",
        ])
    elif gate_name == "gate_b_dast_advisory":
        lines.append(
            f"| **DAST** (OWASP ZAP) | {dast['CRITICAL']} | {dast['HIGH']} | {dast['MEDIUM']} | {dast['LOW']} |"
        )
    else:
        lines.extend([
            f"| **SAST** (Semgrep) | {sast['CRITICAL']} | {sast['HIGH']} | {sast['MEDIUM']} | {sast['LOW']} |",
            f"| **SCA** (Trivy Deps) | {sca['CRITICAL']} | {sca['HIGH']} | {sca['MEDIUM']} | {sca['LOW']} |",
            f"| **IaC** (Trivy Config) | {iac['CRITICAL']} | {iac['HIGH']} | {iac['MEDIUM']} | {iac['LOW']} |",
            f"| **Secrets** (Trivy Secrets) | {sec['CRITICAL']} | {sec['HIGH']} | {sec['MEDIUM']} | {sec['LOW']} |",
            f"| **Container Image** (Trivy Image) | {img['CRITICAL']} | {img['HIGH']} | {img['MEDIUM']} | {img['LOW']} |",
            f"| **DAST** (OWASP ZAP) | {dast['CRITICAL']} | {dast['HIGH']} | {dast['MEDIUM']} | {dast['LOW']} |",
        ])

    lines.extend([
        f"| **TOTAL EVALUADO** | **{evaluated['CRITICAL']}** | **{evaluated['HIGH']}** | **{evaluated['MEDIUM']}** | **{evaluated['LOW']}** |",
        "",
        "### 🎯 Evaluación de Umbrales de Seguridad",
        "| Severidad | Detectadas | Umbral Permitido | Resultado |",
        "| :--- | :---: | :---: | :---: |",
        f"| **Críticas** | {evaluated['CRITICAL']} | `≤ {thresholds['CRITICAL']}` | {'❌ Superado' if evaluated['CRITICAL'] > thresholds['CRITICAL'] else '✅ OK'} |",
        f"| **Altas** | {evaluated['HIGH']} | `≤ {thresholds['HIGH']}` | {'❌ Superado' if evaluated['HIGH'] > thresholds['HIGH'] else '✅ OK'} |",
        f"| **Medias** | {evaluated['MEDIUM']} | `≤ {thresholds['MEDIUM']}` | {'❌ Superado' if evaluated['MEDIUM'] > thresholds['MEDIUM'] else '✅ OK'} |",
        "",
    ])

    if score is not None and grade is not None:
        grade_badge = {
            "A": "🟢 **Grado A (Excelente — 90-100 pts)**",
            "B": "🟢 **Grado B (Bueno — 80-89 pts)**",
            "C": "🟡 **Grado C (Aceptable Mínimo — 70-79 pts)**",
            "D": "🟠 **Grado D (Riesgo Elevado — 60-69 pts)**",
            "F": "🔴 **Grado F (Inaceptable — <60 pts)**",
        }.get(grade, f"Grado {grade}")

        grade_passed = grade in ("A", "B", "C") if min_grade == "C" else True

        lines.extend([
            f"### 🏅 Enterprise Security Scorecard ({project_name} Posture)",
            f"- **Puntuación de Seguridad:** **`{score} / 100`**",
            f"- **Calificación Obtenida:** {grade_badge}",
            f"- **Mínimo Requerido para Despliegue:** `Grado {min_grade}` ({'✅ Cumplido' if grade_passed else '❌ Incumplido'})",
            f"- **SLAs Vencidos:** `{sla_breached}` ({'✅ Ninguno' if sla_breached == 0 else '🚨 ' + str(sla_breached) + ' vencidos'})",
            f"- **SBOM CycloneDX:** `{sbom_components}` componentes inventariados" if sbom_components > 0 else "- **SBOM CycloneDX:** No adjuntado en este gate",
            "",
        ])
        if score_breakdown:
            lines.append("<details><summary>🔍 Desglose de Penalizaciones del Scorecard</summary>\n")
            for item in score_breakdown:
                lines.append(f"- {item}")
            lines.append("\n</details>\n")

    with open(summary_file, "a", encoding="utf-8") as sf:
        sf.write("\n".join(lines) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="DevSecOps Multi-Gate & Scorecard Evaluator (NodeGoat)")
    parser.add_argument("--project", default="03-owasp-nodegoat", help="Nombre del proyecto")
    parser.add_argument(
        "--mode",
        choices=["advisory", "dast-advisory", "blocking"],
        default="advisory",
        help="Modo de evaluación del Quality Gate",
    )
    parser.add_argument(
        "--gate",
        default="",
        help="Nombre de la clave de Gate en quality_gate_policy.json (ej: gate_a_advisory, gate_b_dast_advisory, gate_c_compliance_blocking)",
    )
    parser.add_argument("--policy", default="config/quality_gate_policy.json")
    parser.add_argument("--semgrep", default="")
    parser.add_argument("--trivy-sca", default="")
    parser.add_argument("--trivy-iac", default="")
    parser.add_argument("--trivy-secrets", default="", help="Informe de secretos de Trivy")
    parser.add_argument("--trivy-image", default="", help="Informe de escaneo de imagen Docker de Trivy")
    parser.add_argument("--sbom", default="", help="Archivo SBOM CycloneDX JSON")
    parser.add_argument("--zap", default="")
    parser.add_argument("--defectdojo", default="", help="JSON consolidado exportado desde DefectDojo API v2")
    parser.add_argument("--critical", type=int, default=None)
    parser.add_argument("--high", type=int, default=None)
    parser.add_argument("--medium", type=int, default=None)
    parser.add_argument("--summary-file", default=os.environ.get("GITHUB_STEP_SUMMARY", ""))
    args = parser.parse_args()

    # Determinar el nombre de clave del Gate
    if args.gate:
        gate_key = args.gate
    elif args.mode == "advisory":
        gate_key = "gate_a_advisory"
    elif args.mode == "dast-advisory":
        gate_key = "gate_b_dast_advisory"
    else:
        gate_key = "gate_c_compliance_blocking"

    thresholds, scorecard_cfg = load_policy(args.policy, gate_key)
    if args.critical is not None:
        thresholds["CRITICAL"] = args.critical
    if args.high is not None:
        thresholds["HIGH"] = args.high
    if args.medium is not None:
        thresholds["MEDIUM"] = args.medium

    sast = parse_semgrep_report(args.semgrep)
    sca = parse_trivy_report(args.trivy_sca)
    iac = parse_trivy_report(args.trivy_iac)
    sec = parse_trivy_secrets(args.trivy_secrets)
    img = parse_trivy_report(args.trivy_image)
    dast = parse_zap_report(args.zap)

    sbom_components = 0
    if args.sbom and os.path.exists(args.sbom):
        try:
            with open(args.sbom, "r", encoding="utf-8") as sf:
                sbom_data = json.load(sf)
            sbom_components = len(sbom_data.get("components", []))
        except Exception:
            sbom_components = 0

    dd_info = parse_defectdojo_active(args.defectdojo) if gate_key == "gate_c_compliance_blocking" else None
    sla_breached_count = 0

    if dd_info is not None:
        evaluated = dd_info["counts"]
        sla_breached_count = dd_info.get("sla_breached", 0)
        source_label = "OWASP DefectDojo API v2 (hallazgos activos post-triaje, deduplicación y SLA)"
    elif gate_key == "gate_b_dast_advisory":
        evaluated = dast
        source_label = "OWASP ZAP (DAST dinámico en Staging)"
    elif gate_key == "gate_a_advisory":
        evaluated = {
            k: sast[k] + sca[k] + iac[k] + sec[k] + img[k]
            for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        }
        source_label = "Informes estáticos (SAST + SCA + IaC + Secrets + Container Image)"
    else:
        evaluated = {
            k: sast[k] + sca[k] + iac[k] + sec[k] + img[k] + dast[k]
            for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        }
        source_label = "Informes agregados reales (SAST + SCA + IaC + Secrets + Image + DAST)"

    # Scorecard calculation (activo en Gate C)
    score, grade, breakdown = None, None, None
    if gate_key == "gate_c_compliance_blocking" and scorecard_cfg.get("enabled", True):
        weights = scorecard_cfg.get("weights", {"CRITICAL": 35, "HIGH": 15, "MEDIUM": 5, "LOW": 1})
        score, grade, breakdown = calculate_scorecard(evaluated, sla_breached_count, weights)

    print("=" * 80)
    print(f"  QUALITY GATE ({gate_key.upper()}) — {args.project}")
    print("=" * 80)
    print(f"Fuente evaluada: {source_label}")
    print("-" * 80)
    print(f"{'CAPA / HERRAMIENTA':<26} | {'CRITICAL':<8} | {'HIGH':<6} | {'MEDIUM':<8} | {'LOW':<6}")
    print("-" * 80)
    if gate_key in ("gate_a_advisory", "gate_c_compliance_blocking"):
        print(f"{'SAST (Semgrep)':<26} | {sast['CRITICAL']:<8} | {sast['HIGH']:<6} | {sast['MEDIUM']:<8} | {sast['LOW']:<6}")
        print(f"{'SCA (Trivy Deps)':<26} | {sca['CRITICAL']:<8} | {sca['HIGH']:<6} | {sca['MEDIUM']:<8} | {sca['LOW']:<6}")
        print(f"{'IaC (Trivy Config)':<26} | {iac['CRITICAL']:<8} | {iac['HIGH']:<6} | {iac['MEDIUM']:<8} | {iac['LOW']:<6}")
        print(f"{'Secrets (Trivy Secrets)':<26} | {sec['CRITICAL']:<8} | {sec['HIGH']:<6} | {sec['MEDIUM']:<8} | {sec['LOW']:<6}")
        print(f"{'Image (Trivy Container)':<26} | {img['CRITICAL']:<8} | {img['HIGH']:<6} | {img['MEDIUM']:<8} | {img['LOW']:<6}")
    if gate_key in ("gate_b_dast_advisory", "gate_c_compliance_blocking"):
        print(f"{'DAST (OWASP ZAP)':<26} | {dast['CRITICAL']:<8} | {dast['HIGH']:<6} | {dast['MEDIUM']:<8} | {dast['LOW']:<6}")
    print("-" * 80)
    print(f"{'TOTAL EVALUADO':<26} | {evaluated['CRITICAL']:<8} | {evaluated['HIGH']:<6} | {evaluated['MEDIUM']:<8} | {evaluated['LOW']:<6}")
    if score is not None:
        print(f"[🏅 Scorecard] Score: {score}/100 | Grado: {grade} (Mínimo: {scorecard_cfg.get('min_grade_passing', 'C')})")
    if dd_info is not None:
        print(f"[⏱️ SLA Tracking] En plazo: {dd_info.get('sla_on_time', 0)} | En riesgo: {dd_info.get('sla_warning', 0)} | Vencidas: {sla_breached_count}")
    print("=" * 80)

    breaches: List[str] = []
    if evaluated["CRITICAL"] > thresholds["CRITICAL"]:
        breaches.append(f"Críticas ({evaluated['CRITICAL']}) > umbral ({thresholds['CRITICAL']})")
    if evaluated["HIGH"] > thresholds["HIGH"]:
        breaches.append(f"Altas ({evaluated['HIGH']}) > umbral ({thresholds['HIGH']})")
    if evaluated["MEDIUM"] > thresholds["MEDIUM"]:
        breaches.append(f"Medias ({evaluated['MEDIUM']}) > umbral ({thresholds['MEDIUM']})")

    # Si es Gate C, validar además Scorecard y SLAs
    if gate_key == "gate_c_compliance_blocking":
        min_grade = scorecard_cfg.get("min_grade_passing", "C")
        if grade in ("D", "F") and min_grade == "C":
            breaches.append(f"Security Scorecard insufiente: Grado {grade} ({score}/100) < mínimo requerido ({min_grade})")
        if sla_breached_count > 0:
            breaches.append(f"SLA corporativo incumplido: {sla_breached_count} hallazgo(s) con SLA vencido")

    passed = len(breaches) == 0

    write_markdown_summary(
        args.summary_file,
        args.project,
        gate_key,
        args.mode,
        sast,
        sca,
        iac,
        sec,
        img,
        dast,
        evaluated,
        source_label,
        thresholds,
        breaches,
        passed,
        score,
        grade,
        scorecard_cfg.get("min_grade_passing", "C"),
        breakdown,
        sla_breached_count,
        sbom_components,
    )

    if gate_key in ("gate_a_advisory", "gate_b_dast_advisory"):
        if breaches:
            print(f"[!] {gate_key.upper()}: Umbrales o alertas detectadas -> " + "; ".join(breaches))
            print("[i] Retornando Exit Code 1 para activar el estado de advertencia (continue-on-error: true permite continuar).")
            sys.exit(1)
        print(f"[+] {gate_key.upper()}: Sin infracciones de umbral (Exit Code 0).")
        sys.exit(0)

    # Gate C (Bloqueante)
    if not passed:
        print("[X] BLOQUEADO: " + "; ".join(breaches))
        print("[!] Despliegue a producción detenido (Exit Code 1).")
        sys.exit(1)

    print("[+] APROBADO: Todos los umbrales, Scorecard y SLAs cumplidos (Exit Code 0).")
    sys.exit(0)


if __name__ == "__main__":
    main()
