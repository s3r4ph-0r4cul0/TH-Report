<p align="center">
  <img src="https://github.com/user-attachments/assets/00af2779-7116-4d41-9c4e-a4bfa53948c9" alt="Squeak the Cloud Banner" width="700">
</p>

<p align="center">
  <a href="https://github.com/s3r4ph-0r4cul0/SqueakTheCloud/releases"><img src="https://img.shields.io/github/release/s3r4ph-0r4cul0/SqueakTheCloud.svg"></a>
  <a href="https://github.com/s3r4ph-0r4cul0/SqueakTheCloud/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
  <a href="https://goreportcard.com/report/github.com/s3r4ph-0r4cul0/SqueakTheCloud"><img src="https://goreportcard.com/badge/github.com/s3r4ph-0r4cul0/SqueakTheCloud"></a>
  <a href="https://twitter.com/s3r4ph_0r4cul0"><img src="https://img.shields.io/twitter/follow/s3r4ph_0r4cul0.svg?logo=twitter&style=flat&color=1DA1F2"></a>
</p>

<p align="center">
  <b>Threat Intel Monitor (TH-Report) 🚨</b> Este projeto é um monitor automatizado de relatórios de inteligência de ameaças (Threat Intelligence) do Google. Ele consome o feed RSS do Google Threat Intel e envia alertas formatados no WhatsApp do desenvolvedor utilizando o serviço CallMeBot. 
</p>
<p align="center">
    <b>O projeto foi projetado para rodar de forma serverless e autônoma utilizando o GitHub Actions.</b>
</p>


---

## ⚙️ Como Funciona?

```mermaid
graph LR
    A[Cron: A cada 4h] --> B[GitHub Action Inicia]
    B --> C[Executa monitor.js]
    C --> D[Consome Feed RSS]
    D --> E{Há relatórios novos?}
    E -- Sim --> F[Envia ao WhatsApp]
    F --> G[Atualiza last_report.json]
    G --> H[Commit & Push do novo estado]
    E -- Não --> I[Encerra]
```

1.  **Agendamento**: O GitHub Actions executa o script a cada 4 horas (via Cron no workflow `.github/workflows/monitor.yml`).
2.  **Verificação de Novos Itens**: O script compara a URL do último relatório enviado (salva localmente em `last_report.json`) com os itens disponíveis no feed.
3.  **Processamento Resiliente**: Caso haja múltiplos posts novos no intervalo, o monitor os processa do mais antigo para o mais recente, enviando uma notificação por vez.
4.  **Resiliência a Falhas**: O estado em `last_report.json` só é atualizado caso o envio de WhatsApp de cada post seja confirmado (HTTP status 200). Se falhar, a execução é interrompida com código de erro, prevenindo perda de alertas.

---

## 🛠️ Configuração Local

Para executar ou testar o projeto na sua máquina:

### 1. Pré-requisitos
*   Node.js instalado (versão 20 ou superior recomendada).

### 2. Instalação das Dependências
Clone o repositório e instale as dependências:
```bash
npm install
```

### 3. Variáveis de Ambiente
Crie um arquivo `.env` na raiz do projeto contendo as suas chaves do **CallMeBot**:
```env
WHATSAPP_PHONE=SeuTelefoneComDDI      # Exemplo: +5511999999999
WHATSAPP_API_KEY=SuaApiKeyDoCallMeBot # Chave obtida via bot do CallMeBot
```
> ⚠️ **Nota**: O arquivo `.env` já está listado no `.gitignore` para evitar vazamentos de chaves para o GitHub.

### 4. Execução Local
Execute o monitor manualmente:
```bash
node monitor.js
```

---

## 🚀 Configuração no GitHub (GitHub Actions)

Para que o monitor funcione automaticamente no GitHub Actions, você precisa registrar as suas chaves nas configurações do repositório:

1.  No seu repositório no GitHub, acesse **Settings** > **Secrets and variables** > **Actions**.
2.  Adicione duas novas **Repository secrets**:
    *   `WHATSAPP_PHONE`: o número de telefone com o DDI (ex: `+5511999999999`).
    *   `WHATSAPP_API_KEY`: a chave de API fornecida pelo CallMeBot.
3.  O workflow rodará automaticamente a cada 4 horas. Você também pode acioná-lo manualmente na aba **Actions** clicando em **Run workflow**.
