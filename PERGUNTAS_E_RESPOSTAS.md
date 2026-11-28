# Perguntas e Respostas — 04 OWASP WebGoat (Java / Spring Boot)

Guia específico de estudo e defesa oral para o projeto **`04-owasp-webgoat`**.

---

### 1. Como as ferramentas mudam quando saímos de Node.js para Java (WebGoat)?
- **SAST:** o **Semgrep** continua funcionando, mas trocamos o ruleset para **`p/java` + `p/owasp-top-ten`**, que analisa AST Java para detectar concatenação em `Statement.executeQuery()` (SQLi), parsers XML sem desabilitar DTD (XXE), `ObjectInputStream.readObject()` (Deserialização Insegura) e `Random` não criptográfico.
- **SCA:** o **Trivy `fs`** detecta automaticamente o gerenciador **Maven (`pom.xml`)** em vez de `package-lock.json`, identificando CVEs em Spring, Jackson, HSQLDB, Logback, etc.
- **DAST e IaC:** **OWASP ZAP** e **Trivy `config`** são independentes da linguagem de backend (DAST fala HTTP; IaC lê Docker/Kubernetes).

### 2. Por que usar Semgrep em Java em vez de SonarQube ou SpotBugs?
- **Semgrep CE** não precisa compilar o projeto Maven (`mvn package`) nem manter um servidor SonarQube externo com banco PostgreSQL — roda em segundos dentro do GitHub Actions sobre `target-app/src`.
- *Limitação a citar na banca:* Semgrep CE faz análise intraprocedural e não substitui uma análise de bytecode completa com rastreamento interprocedural profundo (como CodeQL ou SonarQube Enterprise).

### 3. Qual a diferença entre Trivy SCA e OWASP Dependency-Check em projetos Java/Maven?
O **OWASP Dependency-Check** baixa e indexa a base completa da NVD (lento em CI e exige chave de API da NVD para não sofrer *rate limit*). O **Trivy** usa um banco pré-compilado rápido via OCI (`ghcr.io/aquasecurity/trivy-db`), analisa `pom.xml` em poucos segundos e unifica SCA + IaC na mesma ferramenta.

### 4. Por que o staging do WebGoat usa a imagem `webgoat/webgoat:latest` na porta `8080/WebGoat/login`?
Compilar todos os módulos Maven do WebGoat dentro de um runner CI consome muito tempo e memória; usar a imagem oficial `webgoat/webgoat:latest` no staging garante boot confiável em ~30–60s para o OWASP ZAP atacar `http://127.0.0.1:8080/WebGoat/login`. *(Nota: como o WebGoat exige login para acessar lições internas, o ZAP sem autenticação cobre a superfície pública de login/cabeçalhos/cookies, enquanto o Semgrep SAST cobre 100% do código interno das lições — provando por que SAST e DAST são complementares!)*

### 5. Por que o enunciado cita WebGoat na Figura 4 e devemos tomar cuidado?
A Figura 4 do enunciado usa WebGoat em **GitLab CI/CD** com SonarQube + Dependency-Check + Checkov apenas como exemplo ilustrativo. Neste laboratório implementamos em **GitHub Actions** com **Semgrep + Trivy (SCA/IaC) + OWASP ZAP + DefectDojo API v2**, com diagramas 100% adaptados ao nosso pipeline real.
