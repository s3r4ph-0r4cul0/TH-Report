import 'dotenv/config'; // Garante a leitura do seu arquivo .env
import fs from 'fs';
import axios from 'axios';
import Parser from 'rss-parser';

const parser = new Parser();

// A URL do FeedBurner que você encontrou!
const URL_RSS = "https://feeds.feedburner.com/threatintelligence/pvexyqv7v0v";
const WHATSAPP_PHONE = process.env.WHATSAPP_PHONE;
const WHATSAPP_API_KEY = process.env.WHATSAPP_API_KEY;
const DB_FILE = "last_report.json";

// Validação inicial das variáveis
if (!WHATSAPP_PHONE || !WHATSAPP_API_KEY) {
  console.error("❌ ERRO: WHATSAPP_PHONE ou WHATSAPP_API_KEY não encontrados no seu .env");
  process.exit(1);
}

async function enviarWhatsapp(texto) {
  const textoCodificado = encodeURIComponent(texto);
  const url = `https://api.callmebot.com/whatsapp.php?phone=${WHATSAPP_PHONE}&text=${textoCodificado}&apikey=${WHATSAPP_API_KEY}`;
  
  try {
    const resposta = await axios.get(url);
    if (resposta.status === 200) {
      console.log("✅ Notificação enviada com sucesso ao WhatsApp!");
    }
  } catch (error) {
    console.error("❌ Erro ao enviar mensagem para o WhatsApp:", error.message);
  }
}

async function buscarUltimoReport() {
  try {
    console.log("🌐 Conectando e lendo o FeedBurner...");
    const feed = await parser.parseURL(URL_RSS);
    
    if (feed.items && feed.items.length > 0) {
      // Pega o primeiro item da lista (o mais recente)
      const ultimoPost = feed.items[0];
      console.log(`📡 Último post encontrado no feed: "${ultimoPost.title}"`);
      
      return {
        titulo: ultimoPost.title,
        url: ultimoPost.link
      };
    }
    
    return null;
  } catch (error) {
    console.error("❌ Erro ao processar o Feed RSS:", error.message);
    return null;
  }
}

async function main() {
  console.log("🔍 Iniciando o monitor de Threat Intel...");
  const novoReport = await buscarUltimoReport();

  if (!novoReport) {
    console.log("⚠️ Nenhum relatório pôde ser extraído do feed.");
    return;
  }

  let ultimoGravado = {};

  // Lê o histórico local se ele existir
  if (fs.existsSync(DB_FILE)) {
    try {
      const dadosAntigos = fs.readFileSync(DB_FILE, 'utf-8');
      ultimoGravado = JSON.parse(dadosAntigos);
    } catch (e) {
      console.log("Arquivo de histórico vazio, iniciando um novo.");
    }
  }

  // Compara se o link do post mais novo é diferente do que guardamos antes
  if (novoReport.url !== ultimoGravado.url) {
    console.log("🆕 Novo relatório detectado! Preparando envio...");
    
    const mensagem = `🚨 *Novo Report de Threat Intel (Google)* 🚨\n\n*Título:* ${novoReport.titulo}\n\n*Link:* ${novoReport.url}`;

    await enviarWhatsapp(mensagem);

    // Atualiza o arquivo JSON para não repetir o alerta na próxima vez
    fs.writeFileSync(DB_FILE, JSON.stringify(novoReport, null, 2));
    console.log("💾 Histórico local atualizado em last_report.json");
  } else {
    console.log("☕ Nenhuma novidade no feed. O último relatório já foi enviado anteriormente.");
  }
}

// Executa a função principal
main();