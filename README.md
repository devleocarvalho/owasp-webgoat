# 04 — OWASP WebGoat (Java / Spring Boot / Maven)

Laboratório DevSecOps completo **sem mocks** aplicado ao **[OWASP WebGoat](https://owasp.org/www-project-webgoat/)** — aplicação Java / Spring Boot / Maven mantida pela OWASP.

## Stack e Ferramentas Escolhidas

| Camada | Ferramenta | O que analisa neste projeto | Relatório (artefato) |
| :--- | :--- | :--- | :--- |
| **Código-fonte** | `WebGoat/WebGoat` (checkout oficial no CI) | Java + Spring Boot + Maven (`pom.xml`) | — |
| **SAST** | **Semgrep CE** (`p/java`, `p/owasp-top-ten`) | `target-app/src`: SQLi JDBC, XXE, Deserialização insegura, Path Traversal, SSRF, criptografia fraca | `semgrep_report.json` / `.sarif` |
| **SCA** | **Trivy `fs`** (`vuln,secret`) | Dependências Maven declaradas em `target-app/pom.xml` | `trivy_sca_report.json` |
| **IaC** | **Trivy `config`** | `Dockerfile` do WebGoat + `infra/docker-compose.yml` + `infra/kubernetes/` | `trivy_iac_report.json` |
| **DAST** | **OWASP ZAP** (`zap-baseline.py` / `zap-full-scan.py`) | Imagem oficial `webgoat/webgoat:latest` em `http://127.0.0.1:8080/WebGoat/login` | `zap_report.xml` / `.json` / `.html` |
| **ASPM** | **OWASP DefectDojo API v2** | Produto `OWASP WebGoat` / Engagement `DevSecOps CI/CD Pipeline` | `defectdojo_consolidated.json` |

## Diagramas (Objetivo 1)
- **1.a Arquitetura do Pipeline:** [`diagramas/1a_pipeline_devsecops.svg`](./diagramas/1a_pipeline_devsecops.svg)
- **1.b Fluxo ante uma Vulnerabilidade:** [`diagramas/1b_flujo_vulnerabilidad.svg`](./diagramas/1b_flujo_vulnerabilidad.svg)

## Como executar
1. Crie um repositório no GitHub com esta pasta.
2. Configure `DEFECTDOJO_URL` e `DEFECTDOJO_API_KEY` em **GitHub Secrets**.
3. Faça `git push` para `main` (o staging sobe `webgoat/webgoat:latest` na porta `8080` e o OWASP ZAP escaneia `/WebGoat/login`).

## Estudo e Defesa
Consulte [`PERGUNTAS_E_RESPOSTAS.md`](./PERGUNTAS_E_RESPOSTAS.md) para perguntas específicas sobre Java/WebGoat.
