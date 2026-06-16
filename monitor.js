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
      return true;
    }
  } catch (error) {
    console.error("❌ Erro ao enviar mensagem para o WhatsApp:", error.message);
  }
  return false;
}

async function buscarFeed() {
  try {
    console.log("🌐 Conectando e lendo o FeedBurner...");
    const feed = await parser.parseURL(URL_RSS);
    return feed.items || [];
  } catch (error) {
    console.error("❌ Erro ao processar o Feed RSS:", error.message);
    return [];
  }
}

async function main() {
  console.log("🔍 Iniciando o monitor de Threat Intel...");
  
  let ultimoGravado = {};

  // Lê o histórico local se ele existir
  if (fs.existsSync(DB_FILE)) {
    try {
      const dadosAntigos = fs.readFileSync(DB_FILE, 'utf-8');
      ultimoGravado = JSON.parse(dadosAntigos);
    } catch (e) {
      console.log("⚠️ Arquivo de histórico corrompido ou vazio, iniciando um novo.");
    }
  }

  const feedItems = await buscarFeed();

  if (feedItems.length === 0) {
    console.log("⚠️ Nenhum relatório pôde ser extraído do feed.");
    return;
  }

  // Identifica quais relatórios são novos comparando as URLs
  const indexUltimoGravado = feedItems.findIndex(item => item.link === ultimoGravado.url);
  let novosPosts = [];

  if (indexUltimoGravado === -1) {
    // Se o estado anterior não for encontrado, processa apenas o post mais novo do feed
    console.log("ℹ️ Histórico anterior não encontrado no feed. Alertando apenas o post mais recente.");
    novosPosts = [feedItems[0]];
  } else if (indexUltimoGravado === 0) {
    console.log("☕ Nenhuma novidade no feed. O último relatório já foi enviado anteriormente.");
    return;
  } else {
    // Coleta todos os posts novos que estão antes do indexUltimoGravado no feed
    novosPosts = feedItems.slice(0, indexUltimoGravado);
  }

  // Inverte para notificar do post mais antigo para o mais recente
  novosPosts.reverse();
  console.log(`🆕 ${novosPosts.length} novo(s) relatório(s) detectado(s)! Preparando envios...`);

  for (const post of novosPosts) {
    const report = {
      titulo: post.title,
      url: post.link
    };
    
    console.log(`📡 Enviando: "${report.titulo}"`);
    const mensagem = `🚨 *Novo Report de Threat Intel (Google)* 🚨\n\n*Título:* ${report.titulo}\n\n*Link:* ${report.url}`;
    
    const sucesso = await enviarWhatsapp(mensagem);
    if (sucesso) {
      // Atualiza o arquivo de estado local imediatamente para manter o progresso salvo
      fs.writeFileSync(DB_FILE, JSON.stringify(report, null, 2));
      console.log(`💾 Histórico local atualizado: "${report.titulo}"`);
    } else {
      console.error("❌ Falha crítica ao enviar notificação. Execução interrompida para evitar perda de alertas.");
      process.exit(1); // Encerra com erro para falhar o GitHub Actions e alertar o desenvolvedor
    }
  }
}

// Executa a função principal
main();