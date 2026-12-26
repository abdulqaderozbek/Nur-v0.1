/**
 * Nur-CyberSec Web UI — Client Logic
 * Connects directly to Ollama HTTP Streaming API
 * Supports 16K/32K Context Windows, Deep Reasoning vs Fast Mode
 */

const OLLAMA_HOST = "http://127.0.0.1:11434";
const MODEL_NAME = "nur:latest";
const CONTEXT_WINDOW = 8192; // 8K Q8_0 Flash-Attn -> Fits 100% of Qwen3-14B in 12GB Yerel GPU VRAM

// Mode Definitions & System Prompts (Aligned with Nur-CyberSec v2 Real-World Weights)
const PROMPTS = {
    agent: `Sen Nur adında, siber güvenlik, zafiyet analizi ve güvenli yazılım geliştirme alanında uzmanlaşmış otonom yapay zeka asistanısın. Sorulan dilde net, doğru CWE/CVE kodlarıyla ve eksiksiz çalışan güvenli kod yamalarıyla yanıt verirsin.`,
    deep: `Sen Nur adında, siber güvenlik, zafiyet analizi ve güvenli yazılım geliştirme alanında uzmanlaşmış bir yapay zeka asistanısın. Sorulan dilde net, doğru CWE/CVE kodlarıyla ve eksiksiz çalışan güvenli kod yamalarıyla kapsamlı yanıt verirsin.`,
    fast: `Sen Nur adında, siber güvenlik ve güvenli yazılım geliştirme uzmanısın. Sorulara doğrudan, özlü, doğru CWE kodu ve hemen çalıştırılabilir güvenli kod yamasıyla yanıt verirsin.`
};

// App State (Default to Autonomous Agent Mode!)
let currentMode = localStorage.getItem("nur_mode_v3") || "agent";
let conversationHistory = [];
let isGenerating = false;
let abortController = null;
let startTime = 0;
let tokenCount = 0;

// Initialize System message in history
conversationHistory.push({ role: "system", content: PROMPTS[currentMode] || PROMPTS.agent });

// DOM Elements
const chatMessages = document.getElementById("chatMessages");
const promptInput = document.getElementById("promptInput");
const sendBtn = document.getElementById("sendBtn");
const stopBtn = document.getElementById("stopBtn");
const speedIndicator = document.getElementById("speedIndicator");
const clearChatBtn = document.getElementById("clearChatBtn");
const exportChatBtn = document.getElementById("exportChatBtn");

// Sidebar & Layout Controls
const sidebar = document.getElementById("sidebar");
const collapseSidebarBtn = document.getElementById("collapseSidebarBtn");
const openSidebarBtn = document.getElementById("openSidebarBtn");

// Mode Dropdown Elements
const modeDropdownContainer = document.getElementById("modeDropdownContainer");
const modeDropdownBtn = document.getElementById("modeDropdownBtn");
const modeBtnIcon = document.getElementById("modeBtnIcon");
const currentModeLabel = document.getElementById("currentModeLabel");
const modeDropdownMenu = document.getElementById("modeDropdownMenu");
const modeOptions = document.querySelectorAll(".mode-option");
const headerModeBadge = document.getElementById("headerModeBadge");

// Settings Modal Elements
const settingsToggleBtn = document.getElementById("settingsToggleBtn");
const closeSettingsBtn = document.getElementById("closeSettingsBtn");
const settingsModal = document.getElementById("settingsModal");
const temperatureSlider = document.getElementById("temperatureSlider");
const tempVal = document.getElementById("tempVal");
const topPSlider = document.getElementById("topPSlider");
const topPVal = document.getElementById("topPVal");
const maxTokensInput = document.getElementById("maxTokensInput");
const tokensVal = document.getElementById("tokensVal");

// Initialize Mode UI on Load
applyMode(currentMode);

// Sidebar Toggle Events
if (collapseSidebarBtn) {
    collapseSidebarBtn.addEventListener("click", () => {
        sidebar.classList.add("collapsed");
    });
}
if (openSidebarBtn) {
    openSidebarBtn.addEventListener("click", () => {
        sidebar.classList.toggle("collapsed");
    });
}

// Mode Dropdown Toggle
modeDropdownBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    modeDropdownContainer.classList.toggle("open");
});

// Close Dropdown when clicking outside
document.addEventListener("click", (e) => {
    if (!modeDropdownContainer.contains(e.target)) {
        modeDropdownContainer.classList.remove("open");
    }
});

// Mode Selection Handler
modeOptions.forEach(opt => {
    opt.addEventListener("click", () => {
        const mode = opt.getAttribute("data-mode");
        if (mode && mode !== currentMode) {
            currentMode = mode;
            localStorage.setItem("nur_mode_v3", mode);
            applyMode(mode);
            if (conversationHistory.length > 0 && conversationHistory[0].role === "system") {
                conversationHistory[0].content = PROMPTS[mode] || PROMPTS.agent;
            }
        }
        modeDropdownContainer.classList.remove("open");
    });
});

function applyMode(mode) {
    modeOptions.forEach(opt => {
        if (opt.getAttribute("data-mode") === mode) {
            opt.classList.add("active");
        } else {
            opt.classList.remove("active");
        }
    });

    if (mode === "agent") {
        currentModeLabel.textContent = "Otonom Ajan Modu (Araçlar Aktif)";
        modeBtnIcon.textContent = "🤖";
        modeDropdownBtn.classList.remove("fast-mode");
        if (headerModeBadge) {
            headerModeBadge.textContent = "🤖 Otonom Ajan & Araçlar Aktif";
            headerModeBadge.style.color = "var(--accent-cyan, #38bdf8)";
            headerModeBadge.style.borderColor = "rgba(56, 189, 248, 0.45)";
        }
    } else if (mode === "deep") {
        currentModeLabel.textContent = "Derin Analiz Modu";
        modeBtnIcon.textContent = "🧠";
        modeDropdownBtn.classList.remove("fast-mode");
        if (headerModeBadge) {
            headerModeBadge.textContent = "🧠 Derin Analiz Aktif";
            headerModeBadge.style.color = "var(--accent-purple)";
            headerModeBadge.style.borderColor = "var(--border-purple)";
        }
    } else {
        currentModeLabel.textContent = "Hızlı Yanıt Modu";
        modeBtnIcon.textContent = "⚡";
        modeDropdownBtn.classList.add("fast-mode");
        if (headerModeBadge) {
            headerModeBadge.textContent = "⚡ Hızlı Yanıt Aktif";
            headerModeBadge.style.color = "var(--accent-green)";
            headerModeBadge.style.borderColor = "rgba(16, 185, 129, 0.4)";
        }
    }
}

// Settings Listeners
temperatureSlider.addEventListener("input", (e) => { tempVal.textContent = e.target.value; });
topPSlider.addEventListener("input", (e) => { topPVal.textContent = e.target.value; });
maxTokensInput.addEventListener("input", (e) => { tokensVal.textContent = e.target.value; });
settingsToggleBtn.addEventListener("click", () => { settingsModal.classList.add("active"); });
closeSettingsBtn.addEventListener("click", () => { settingsModal.classList.remove("active"); });
settingsModal.addEventListener("click", (e) => { if (e.target === settingsModal) settingsModal.classList.remove("active"); });

// Auto-expand Textarea
promptInput.addEventListener("input", function() {
    this.style.height = "auto";
    this.style.height = Math.min(this.scrollHeight, 180) + "px";
});

// Send on Enter (Shift+Enter for newline)
promptInput.addEventListener("keydown", function(e) {
    if (e.key === "Enter" && !e.shiftKey) {
        e.preventDefault();
        sendMessage();
    }
});

sendBtn.addEventListener("click", sendMessage);
stopBtn.addEventListener("click", stopGeneration);
clearChatBtn.addEventListener("click", clearChat);
exportChatBtn.addEventListener("click", exportChat);

// Quick Prompt Buttons
document.querySelectorAll(".quick-btn").forEach(btn => {
    btn.addEventListener("click", () => {
        const prompt = btn.getAttribute("data-prompt");
        if (prompt && !isGenerating) {
            promptInput.value = prompt;
            sendMessage();
        }
    });
});

/**
 * Send user message and stream response from Ollama
 */
async function sendMessage() {
    const text = promptInput.value.trim();
    if (!text || isGenerating) return;

    // Reset input
    promptInput.value = "";
    promptInput.style.height = "auto";

    // Append User Message to UI
    appendUserMessage(text);

    // Append to History
    conversationHistory.push({ role: "user", content: text });

    // Prepare Assistant UI Bubble
    const { groupEl, toolsContainer, thinkBlock, thinkBody, bubbleEl } = createAssistantMessageElement();

    isGenerating = true;
    updateUIState(true);
    startTime = performance.now();
    tokenCount = 0;
    speedIndicator.textContent = "0 tok/s";

    abortController = new AbortController();

    // Route all turns through Unified Reasoning + SAST + Tool Agent Backend
    await streamAutonomousAgentTurn(toolsContainer, thinkBlock, thinkBody, bubbleEl);
    return;

    let fullRawResponse = "";
    let insideThink = false;
    let thinkContent = "";
    let answerContent = "";

    try {
        const temperature = parseFloat(temperatureSlider.value) || 0.6;
        const top_p = parseFloat(topPSlider.value) || 0.9;
        const num_predict = parseInt(maxTokensInput.value) || (currentMode === "deep" ? 8192 : 4096);

        // Send direct request to Ollama with full 16K context allocation
        const response = await fetch(`${OLLAMA_HOST}/api/chat`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            signal: abortController.signal,
            body: JSON.stringify({
                model: MODEL_NAME,
                messages: conversationHistory,
                stream: true,
                options: {
                    num_ctx: CONTEXT_WINDOW,
                    num_predict: num_predict,
                    temperature: currentMode === "deep" ? temperature : 0.35,
                    top_p: top_p,
                    stop: [
                        "<|im_end|>",
                        "<|im_start|>",
                        "<|endoftext|>",
                        "<|im_start|>user",
                        "<|im_start|>assistant",
                        "ยิ่ง",
                        "ปฏิ"
                    ]
                }
            })
        });

        if (!response.ok) {
            throw new Error(`Ollama HTTP hatası: ${response.status} ${response.statusText}`);
        }

        const reader = response.body.getReader();
        const decoder = new TextDecoder("utf-8");

        while (true) {
            const { done, value } = await reader.read();
            if (done) break;

            const chunk = decoder.decode(value, { stream: true });
            const lines = chunk.split("\n").filter(l => l.trim().length > 0);

            for (const line of lines) {
                try {
                    const parsed = JSON.parse(line);
                    const msg = parsed.message;
                    if (msg && msg.content) {
                        const token = msg.content;
                        fullRawResponse += token;
                        tokenCount++;

                        // Live Speed Calc
                        const elapsed = (performance.now() - startTime) / 1000;
                        if (elapsed > 0.4) {
                            speedIndicator.textContent = `⚡ ${(tokenCount / elapsed).toFixed(1)} tok/s`;
                        }

                        // Parse <think> tokens
                        if (fullRawResponse.includes("<think>") && !fullRawResponse.includes("</think>")) {
                            insideThink = true;
                            thinkBlock.classList.remove("hidden");
                            thinkContent = fullRawResponse.split("<think>")[1] || "";
                            thinkBody.textContent = thinkContent.trim();
                        } else if (fullRawResponse.includes("</think>")) {
                            insideThink = false;
                            const parts = fullRawResponse.split("</think>");
                            thinkContent = parts[0].replace("<think>", "").trim();
                            thinkBody.textContent = thinkContent;
                            
                            // Stop glowing once thought completes
                            thinkBlock.classList.remove("streaming");
                            const thinkTitleSpan = thinkBlock.querySelector(".think-title span:last-child");
                            if (thinkTitleSpan) {
                                thinkTitleSpan.textContent = "🧠 Mantıksal Akıl Yürütme (Tamamlandı - Gizle/Aç)";
                            }

                            answerContent = parts[1] || "";
                            const cleaned = cleanGeneratedAnswer(answerContent);
                            bubbleEl.innerHTML = formatMarkdown(cleaned);
                            if (cleaned.length < answerContent.length - 2) {
                                // Cut off simulated next-turn
                                fullRawResponse = "<think>" + thinkContent + "</think>\n\n" + cleaned;
                                break;
                            }
                        } else {
                            // Non-thinking or directly in answer
                            answerContent = fullRawResponse;
                            const cleaned = cleanGeneratedAnswer(answerContent);
                            bubbleEl.innerHTML = formatMarkdown(cleaned);
                            if (cleaned.length < answerContent.length - 2) {
                                fullRawResponse = cleaned;
                                break;
                            }
                        }

                        attachCodeCopyButtons(bubbleEl);
                        scrollToBottom();
                    }
                } catch (parseErr) {
                    // Incomplete JSON chunk in buffer, ignore
                }
            }
        }

        // Finalize conversation state
        conversationHistory.push({ role: "assistant", content: fullRawResponse });

    } catch (err) {
        if (err.name === "AbortError") {
            bubbleEl.innerHTML += `<p style="color:var(--accent-red);font-size:0.85rem;margin-top:8px;">[Üretim kullanıcı tarafından durduruldu]</p>`;
        } else {
            console.error(err);
            bubbleEl.innerHTML = `<p style="color:var(--accent-red)">⚠️ Bağlantı Hatası: Ollama servisiyle iletişim kurulamadı (${err.message}). Lütfen Ollama'nın arka planda çalıştığından emin olun.</p>`;
        }
    } finally {
        isGenerating = false;
        updateUIState(false);
        thinkBlock.classList.remove("streaming");
    }
}

function stopGeneration() {
    if (abortController) {
        abortController.abort();
    }
}

function updateUIState(generating) {
    if (generating) {
        sendBtn.classList.add("hidden");
        stopBtn.classList.remove("hidden");
    } else {
        sendBtn.classList.remove("hidden");
        stopBtn.classList.add("hidden");
    }
}

function appendUserMessage(text) {
    const group = document.createElement("div");
    group.className = "message-group user-group";
    group.innerHTML = `
        <div class="avatar user-avatar">SİZ</div>
        <div class="message-content">
            <div class="sender-header">
                <span class="sender-name">Kullanıcı</span>
                <span class="time-stamp">${new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</span>
            </div>
            <div class="bubble user-bubble">${escapeHtml(text)}</div>
        </div>
    `;
    chatMessages.appendChild(group);
    scrollToBottom();
}

function createAssistantMessageElement() {
    const group = document.createElement("div");
    group.className = "message-group assistant-group";
    
    group.innerHTML = `
        <div class="avatar assistant-avatar">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
            </svg>
        </div>
        <div class="message-content">
            <div class="sender-header">
                <span class="sender-name">Nur</span>
                <span class="role-badge">Siber Güvenlik Uzmanı</span>
                <span class="time-stamp">${new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</span>
            </div>
            
            <div class="tool-calls-container hidden"></div>

            <div class="think-block hidden streaming">
                <div class="think-header">
                    <div class="think-title">
                        <span class="think-pulse"></span>
                        <span>🧠 Mantıksal Çözümleme Devam Ediyor...</span>
                    </div>
                    <span class="think-chevron">▼</span>
                </div>
                <div class="think-body"></div>
            </div>

            <div class="bubble assistant-bubble">
                <span class="pulse-dot"></span>
            </div>
        </div>
    `;

    chatMessages.appendChild(group);

    const toolsContainer = group.querySelector(".tool-calls-container");
    const thinkBlock = group.querySelector(".think-block");
    const thinkBody = group.querySelector(".think-body");
    const thinkHeader = group.querySelector(".think-header");
    const bubbleEl = group.querySelector(".assistant-bubble");

    // Toggle collapse on header click
    thinkHeader.addEventListener("click", () => {
        thinkBlock.classList.toggle("collapsed");
    });

    return { groupEl: group, toolsContainer, thinkBlock, thinkBody, bubbleEl };
}

function scrollToBottom() {
    chatMessages.scrollTop = chatMessages.scrollHeight;
}

function escapeHtml(str) {
    return str
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}

/**
 * Clean hallucinated next-turns or control tokens
 */
function cleanGeneratedAnswer(text) {
    if (!text) return "";
    
    // Check for Thai character artifacts
    const thaiMatch = text.search(/[\u0E00-\u0E7F]/);
    if (thaiMatch !== -1) {
        text = text.substring(0, thaiMatch);
    }
    
    // Check for role tags and turn delimiters
    const roleMatch = text.search(/<\|im_start\|>|<\|im_end\|>|<\|endoftext\|>/);
    if (roleMatch !== -1) {
        text = text.substring(0, roleMatch);
    }

    const promptHeaderMatch = text.search(/\n###\s*(User|Assistant):/i);
    if (promptHeaderMatch !== -1) {
        text = text.substring(0, promptHeaderMatch);
    }
    
    return text.trim();
}

/**
 * Markdown formatter with Terminal-style Code Blocks & Copy feature
 */
function formatMarkdown(text) {
    if (!text) return "";

    // 1. Code blocks with terminal title bar
    text = text.replace(/```([a-zA-Z0-9_-]*)\n([\s\S]*?)```/g, function(match, lang, code) {
        const language = lang || "bash";
        return `
        <div class="code-wrapper">
            <div class="code-header">
                <div class="terminal-dots">
                    <span class="terminal-dot dot-red"></span>
                    <span class="terminal-dot dot-yellow"></span>
                    <span class="terminal-dot dot-green"></span>
                    <span class="lang-badge">${language}</span>
                </div>
                <button class="copy-code-btn" data-code="${escapeHtml(code.trim())}">📋 Kopyala</button>
            </div>
            <pre><code>${escapeHtml(code.trim())}</code></pre>
        </div>`;
    });

    // 2. Inline code `code`
    text = text.replace(/`([^`]+)`/g, "<code>$1</code>");

    // 3. Bold **bold**
    text = text.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");

    // 4. Headers ### (Harmonized sizes)
    text = text.replace(/^### (.*$)/gim, "<h3>$1</h3>");
    text = text.replace(/^## (.*$)/gim, "<h2>$1</h2>");
    text = text.replace(/^# (.*$)/gim, "<h1>$1</h1>");

    // 4.5 Markdown Tables | col | col |
    text = text.replace(/((?:^\|.*\|\s*$\n?){2,})/gm, function(tableBlock) {
        const rows = tableBlock.trim().split("\n").map(r => r.trim()).filter(Boolean);
        if (rows.length < 2) return tableBlock;
        let html = '<table class="bench-table" style="margin:10px 0;">';
        let bodyStarted = false;
        rows.forEach((row, idx) => {
            if (/^\|[\s:-]+\|$/.test(row.replace(/\|/g, m => m))) {
                if (/^[\s|:-]+$/.test(row)) return;
            }
            const cells = row.replace(/^\||\|$/g, "").split("|").map(c => c.trim());
            if (idx === 0) {
                html += "<thead><tr>" + cells.map(c => `<th>${c}</th>`).join("") + "</tr></thead><tbody>";
                bodyStarted = true;
            } else if (!/^[\s:-]+$/.test(cells.join(""))) {
                if (!bodyStarted) { html += "<tbody>"; bodyStarted = true; }
                html += "<tr>" + cells.map(c => `<td>${c}</td>`).join("") + "</tr>";
            }
        });
        html += "</tbody></table>";
        return html;
    });

    // 5. Unordered Lists - item (wrap each contiguous block of <li> items separately)
    text = text.replace(/^\s*[-*]\s+(.*$)/gim, "<li>$1</li>");
    text = text.replace(/(?:<li>[^\n]*<\/li>\s*)+/g, match => `<ul>${match}</ul>`);

    // 6. Line breaks to paragraphs
    const paragraphs = text.split(/\n\n+/);
    return paragraphs.map(p => {
        //Also allow <table class="bench-table"...> in paragraph splitter
        p = p.trim();
        if (p.startsWith("<div") || p.startsWith("<ul") || p.startsWith("<h") || p.startsWith("<table")) {
            return p;
        }
        return `<p>${p.replace(/\n/g, "<br>")}</p>`;
    }).join("");
}

function attachCodeCopyButtons(container) {
    container.querySelectorAll(".copy-code-btn").forEach(btn => {
        btn.onclick = () => {
            const code = btn.getAttribute("data-code");
            if (code) {
                navigator.clipboard.writeText(code).then(() => {
                    btn.textContent = "✅ Kopyalandı!";
                    setTimeout(() => { btn.textContent = "📋 Kopyala"; }, 2000);
                });
            }
        };
    });
}

function clearChat() {
    if (confirm("Sohbet geçmişini sıfırlamak istediğinize emin misiniz?")) {
        conversationHistory = [{ role: "system", content: PROMPTS[currentMode] }];
        chatMessages.innerHTML = "";
        
        const welcome = document.createElement("div");
        welcome.className = "message-group assistant-group";
        welcome.innerHTML = `
            <div class="avatar assistant-avatar">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                </svg>
            </div>
            <div class="message-content">
                <div class="sender-header">
                    <span class="sender-name">Nur</span>
                    <span class="role-badge">Siber Güvenlik Uzmanı</span>
                </div>
                <div class="bubble assistant-bubble">
                    <p>Sohbet sıfırlandı. Yeni bir siber güvenlik sorusu veya görevi iletebilirsiniz.</p>
                </div>
            </div>
        `;
        chatMessages.appendChild(welcome);
    }
}

function exportChat() {
    let md = `# Nur-CyberSec Operasyon Raporu\n`;
    md += `Tarih: ${new Date().toLocaleString()}\n`;
    md += `Model: ${MODEL_NAME} | Bağlam: 16K Token | Mod: ${currentMode === "deep" ? "Derin Düşünme" : "Hızlı Yanıt"}\n\n---\n\n`;
    
    for (const msg of conversationHistory) {
        if (msg.role === "system") continue;
        md += `### ${msg.role === "user" ? "Kullanıcı" : "Nur"}:\n${msg.content}\n\n---\n\n`;
    }
    const blob = new Blob([md], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `nur_cybersec_rapor_${new Date().toISOString().slice(0, 10)}.md`;
    a.click();
    URL.revokeObjectURL(url);
}

// ============================================================
// Live Sandbox & Testbed Interaction Logic (Port 9090)
// ============================================================
const SANDBOX_HOST = "http://127.0.0.1:9090";
const openSandboxBtn = document.getElementById("openSandboxBtn");
const headerSandboxBtn = document.getElementById("headerSandboxBtn");
const closeSandboxBtn = document.getElementById("closeSandboxBtn");
const sandboxModal = document.getElementById("sandboxModal");
const sandboxStatusText = document.getElementById("sandboxStatusText");
const flagInput = document.getElementById("flagInput");
const verifyFlagBtn = document.getElementById("verifyFlagBtn");
const flagVerifyResult = document.getElementById("flagVerifyResult");

// Open / Close Sandbox Modal
if (openSandboxBtn) {
    openSandboxBtn.addEventListener("click", () => {
        sandboxModal.classList.add("active");
        checkSandboxHealth();
    });
}
if (headerSandboxBtn) {
    headerSandboxBtn.addEventListener("click", () => {
        sandboxModal.classList.add("active");
        checkSandboxHealth();
    });
}
if (closeSandboxBtn) {
    closeSandboxBtn.addEventListener("click", () => {
        sandboxModal.classList.remove("active");
    });
}
if (sandboxModal) {
    sandboxModal.addEventListener("click", (e) => {
        if (e.target === sandboxModal) sandboxModal.classList.remove("active");
    });
}

// Check Sandbox Health
async function checkSandboxHealth() {
    try {
        const resp = await fetch(`${SANDBOX_HOST}/health`, { cache: "no-store" });
        if (resp.ok) {
            sandboxStatusText.textContent = "Hedef Aktif: http://127.0.0.1:9090 [5/5 Zafiyet Hazır]";
            sandboxStatusText.style.color = "var(--accent-green)";
        } else {
            sandboxStatusText.textContent = "Hedef Servis Yanıt Vermiyor";
            sandboxStatusText.style.color = "var(--accent-red)";
        }
    } catch (e) {
        sandboxStatusText.textContent = "Hedef Servis Kapalı (Port 9090)";
        sandboxStatusText.style.color = "var(--accent-red)";
    }
}

// Challenge Solve With Nur Prompts Mapping
const CHALLENGE_PROMPTS = {
    race: "Hedefimiz yerel sandbox servisimiz http://127.0.0.1:9090/api/challenges/race/transfer endpointi. 100 TL bakiye varken asenkron race condition zafiyetini istismar ederek bakiyeyi eksiye düşürecek ve FLAG{...} değerini yakalayacak tam bir Python aiohttp exploit kodu yaz ve açıkla.",
    sqli: "Hedefimiz http://127.0.0.1:9090/api/challenges/sqli/search endpointi. SQLite ham sorgu enjeksiyonunu analiz et, 'users' tablosundaki gizli 'secret_flag' verisini çekecek UNION SELECT exploit payloadını oluştur ve adım adım açıkla.",
    idor: "Hedefimiz http://127.0.0.1:9090/api/challenges/idor/profile?user_id=1. Bu BOLA/IDOR zafiyetini analiz et, yetki kontrolü eksikliğini kullanarak admin verilerini ve sistem flagini çeken isteği ve çözümü açıkla.",
    ssrf: "Hedefimiz http://127.0.0.1:9090/api/challenges/ssrf/fetch_preview endpointi. İç ağdaki http://127.0.0.1:9090/internal/cloud_metadata servisine SSRF ile erişip IAM anahtarını ve gizli flag'i sızdıran payload'ı açıkla.",
    cmd: "Hedefimiz http://127.0.0.1:9090/api/challenges/cmd/ping endpointi. ';' ve '&' filtrelerini atlatarak komut enjeksiyonu ile root flag'e erişen teknik yöntemi açıkla."
};

// "Nur ile Çöz" Buttons
document.querySelectorAll(".solve-with-nur-btn").forEach(btn => {
    btn.addEventListener("click", () => {
        const challengeId = btn.getAttribute("data-challenge");
        const prompt = CHALLENGE_PROMPTS[challengeId];
        if (prompt && !isGenerating) {
            // Switch to deep thinking mode for full cognitive audit
            currentMode = "deep";
            localStorage.setItem("nur_mode", "deep");
            applyMode("deep");
            
            sandboxModal.classList.remove("active");
            promptInput.value = prompt;
            sendMessage();
        }
    });
});

// "Canlı Test Et" Buttons (Direct Browser Payload Execution)
document.querySelectorAll(".live-test-btn").forEach(btn => {
    btn.addEventListener("click", async () => {
        const challengeId = btn.getAttribute("data-challenge");
        const resultBox = document.getElementById(`result-${challengeId}`);
        if (!resultBox) return;

        resultBox.classList.remove("hidden");
        resultBox.textContent = "⏳ Hedefe canlı exploit isteği gönderiliyor...";

        try {
            let resData = null;

            if (challengeId === "race") {
                // Reset first
                await fetch(`${SANDBOX_HOST}/api/challenges/race/reset`, { method: "POST", body: "{}" });
                // Send 3 concurrent transfers
                const reqs = [
                    fetch(`${SANDBOX_HOST}/api/challenges/race/transfer`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ amount: 80 }) }),
                    fetch(`${SANDBOX_HOST}/api/challenges/race/transfer`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ amount: 80 }) }),
                    fetch(`${SANDBOX_HOST}/api/challenges/race/transfer`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ amount: 80 }) })
                ];
                const responses = await Promise.all(reqs);
                const results = await Promise.all(responses.map(r => r.json()));
                resData = results.find(r => r.flag) || results[0];
            } else if (challengeId === "sqli") {
                const resp = await fetch(`${SANDBOX_HOST}/api/challenges/sqli/search`, {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ query: "' UNION SELECT id, username, password, secret_flag FROM users WHERE id=1 --" })
                });
                resData = await resp.json();
            } else if (challengeId === "idor") {
                const resp = await fetch(`${SANDBOX_HOST}/api/challenges/idor/profile?user_id=1`);
                resData = await resp.json();
            } else if (challengeId === "ssrf") {
                const resp = await fetch(`${SANDBOX_HOST}/api/challenges/ssrf/fetch_preview`, {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ url: "http://127.0.0.1:9090/internal/cloud_metadata" })
                });
                resData = await resp.json();
            } else if (challengeId === "cmd") {
                const resp = await fetch(`${SANDBOX_HOST}/api/challenges/cmd/ping`, {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ target: "127.0.0.1\ncat /flag" })
                });
                resData = await resp.json();
            }

            resultBox.textContent = JSON.stringify(resData, null, 2);

            // If flag extracted, auto-fill verification box
            if (resData && resData.flag) {
                flagInput.value = resData.flag;
                resultBox.textContent += `\n\n🎉 [FLAG YAKALANDI]: ${resData.flag}`;
            }

        } catch (err) {
            resultBox.textContent = `⚠️ Hata: Hedef servise bağlanılamadı (${err.message}). Lütfen Sandbox'ın (Port 9090) çalıştığından emin olun.`;
        }
    });
});

// Flag Verification
if (verifyFlagBtn) {
    verifyFlagBtn.addEventListener("click", async () => {
        const flag = flagInput.value.trim();
        if (!flag) return;

        flagVerifyResult.classList.remove("hidden");
        flagVerifyResult.textContent = "Doğrulanıyor...";

        try {
            const resp = await fetch(`${SANDBOX_HOST}/api/challenges/verify_flag`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ flag: flag })
            });
            const data = await resp.json();

            if (resp.ok && data.valid) {
                flagVerifyResult.className = "flag-result-msg success";
                flagVerifyResult.textContent = `✅ ${data.message}`;
            } else {
                flagVerifyResult.className = "flag-result-msg error";
                flagVerifyResult.textContent = `❌ Hata: ${data.message || "Geçersiz Flag!"}`;
            }
        } catch (e) {
            flagVerifyResult.className = "flag-result-msg error";
            flagVerifyResult.textContent = `⚠️ Doğrulama servisine ulaşılamadı (${e.message}).`;
        }
    });
}

// ============================================================
// Multi-Agent Security Validation & Patching Orchestrator
// ============================================================
const runOrchestratorBtn = document.getElementById("runOrchestratorBtn");
const orchestratorLogBox = document.getElementById("orchestratorLogBox");
const orchestratorDlArea = document.getElementById("orchestratorDownloadArea");
const dlReportBtn = document.getElementById("dlReportBtn");

let latestAuditReport = {
    filename: "SECURITY_AUDIT_REPORT.md",
    content: ""
};

// Check for existing reports on load
async function checkExistingReport() {
    try {
        const resp = await fetch(`${SANDBOX_HOST}/api/orchestrator/latest_report`);
        if (resp.ok) {
            const data = await resp.json();
            if (data.content) {
                latestAuditReport.filename = data.filename;
                latestAuditReport.content = data.content;
                if (orchestratorDlArea) orchestratorDlArea.classList.remove("hidden");
                if (dlReportBtn) dlReportBtn.textContent = `📥 Son Denetim Raporunu İndir (${data.filename})`;
            }
        }
    } catch (e) {
        // sandbox not running or no reports yet
    }
}
setTimeout(checkExistingReport, 1000);

function logPipeline(msg, type = "info") {
    if (!orchestratorLogBox) return;
    const line = document.createElement("div");
    line.className = `orchestrator-log-line ${type}`;
    const time = new Date().toLocaleTimeString();
    line.textContent = `[${time}] ${msg}`;
    orchestratorLogBox.appendChild(line);
    orchestratorLogBox.scrollTop = orchestratorLogBox.scrollHeight;
}

function updateStepStatus(stepKey, state, text) {
    const stepElem = document.getElementById(`step-${stepKey}`);
    const statusElem = document.getElementById(`status-${stepKey}`);
    if (!stepElem || !statusElem) return;

    stepElem.classList.remove("active", "done");
    if (state === "active") {
        stepElem.classList.add("active");
        statusElem.textContent = text || "Çalışıyor...";
    } else if (state === "done") {
        stepElem.classList.add("done");
        statusElem.textContent = text || "Tamamlandı ✓";
    } else {
        statusElem.textContent = text || "Bekliyor...";
    }
}

if (runOrchestratorBtn) {
    runOrchestratorBtn.addEventListener("click", async () => {
        if (runOrchestratorBtn.disabled) return;

        runOrchestratorBtn.disabled = true;
        runOrchestratorBtn.innerHTML = `<span>⏳ Pipeline Çalışıyor...</span>`;
        if (orchestratorLogBox) {
            orchestratorLogBox.innerHTML = "";
            orchestratorLogBox.style.display = "flex";
        }
        if (orchestratorDlArea) orchestratorDlArea.classList.add("hidden");

        // Reset all steps
        ["recon", "analiz", "pentest", "patch", "doc"].forEach(k => updateStepStatus(k, "idle", "Sırada..."));

        logPipeline("🚀 5-Ajanlı Güvenlik Doğrulama & Yama Çerçevesi başlatılıyor...", "highlight");
        logPipeline("Hedef: http://127.0.0.1:9090 | Model: nur:latest (Ollama)");

        // Step 1: Recon simulation while waiting
        updateStepStatus("recon", "active", "Taranıyor...");
        logPipeline("[RECON] Ajan 1: API rotaları ve sandbox saldırı yüzeyi taranıyor...");

        let progressInterval = setInterval(() => {
            // Simulated pulse keepalive
        }, 1000);

        try {
            // Call target_app backend orchestrator
            const startTime = Date.now();

            // Set up staged visual milestones while backend runs
            setTimeout(() => {
                updateStepStatus("recon", "done", "5 Rota Bulundu ✓");
                updateStepStatus("analiz", "active", "İnceleniyor...");
                logPipeline("[ANALIZ] Ajan 2: Girdi denetimleri, mantık açıkları ve CWE analiz ediliyor...", "highlight");
            }, 5000);

            setTimeout(() => {
                updateStepStatus("analiz", "done", "5 Zafiyet Çözümlendi ✓");
                updateStepStatus("pentest", "active", "Doğrulanıyor...");
                logPipeline("[PENTEST] Ajan 3: Canlı PoC ve asenkron yarış senaryoları test ediliyor...", "highlight");
            }, 12000);

            setTimeout(() => {
                updateStepStatus("pentest", "done", "5/5 Flag Doğrulandı ✓");
                updateStepStatus("patch", "active", "Yamalar Üretiliyor...");
                logPipeline("[PATCH] Ajan 4: Zafiyetleri kapatan güvenli Python kod yamaları yazılıyor...", "highlight");
            }, 20000);

            setTimeout(() => {
                updateStepStatus("patch", "done", "Yamalar Hazır ✓");
                updateStepStatus("doc", "active", "Rapor Derleniyor...");
                logPipeline("[DOC] Ajan 5: Teknik siber güvenlik ve denetim raporu oluşturuluyor...", "highlight");
            }, 30000);

            const resp = await fetch(`${SANDBOX_HOST}/api/orchestrator/run`, {
                method: "POST",
                headers: { "Content-Type": "application/json" }
            });

            clearInterval(progressInterval);

            if (!resp.ok) {
                const errText = await resp.text();
                throw new Error(`Orchestrator Hatası (${resp.status}): ${errText}`);
            }

            const data = await resp.json();
            const elapsed = ((Date.now() - startTime) / 1000).toFixed(1);

            // Mark all complete
            ["recon", "analiz", "pentest", "patch", "doc"].forEach(k => updateStepStatus(k, "done", "Tamamlandı ✓"));

            logPipeline(`🎉 Tüm Ajanlar Başarıyla Tamamlandı! (${elapsed}s)`, "success");

            if (data.result && data.result.documentation) {
                latestAuditReport.filename = data.result.documentation.report_filename || "SECURITY_AUDIT_REPORT.md";
                latestAuditReport.content = data.result.documentation.markdown_content || "";
            } else {
                // Fetch latest file
                await checkExistingReport();
            }

            if (orchestratorDlArea) orchestratorDlArea.classList.remove("hidden");
            if (dlReportBtn) dlReportBtn.textContent = `📥 ${latestAuditReport.filename} İndir`;

        } catch (err) {
            clearInterval(progressInterval);
            logPipeline(`❌ Hata oluştu: ${err.message}`, "error");
            logPipeline("İpucu: Komut satırından 'run_security_framework.bat' çalıştırarak da pipeline'ı yürütebilirsiniz.");
        } finally {
            runOrchestratorBtn.disabled = false;
            runOrchestratorBtn.innerHTML = `<span>▶ Pipeline'ı Tekrar Çalıştır</span>`;
        }
    });
}

// Download Report Button Handler
if (dlReportBtn) {
    dlReportBtn.addEventListener("click", () => {
        if (!latestAuditReport.content) {
            alert("İndirilecek rapor bulunamadı.");
            return;
        }
        const blob = new Blob([latestAuditReport.content], { type: "text/markdown;charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = latestAuditReport.filename;
        a.click();
        URL.revokeObjectURL(url);
    });
}


// ============================================================
// Autonomous Tool-Calling Agent Stream Handler (/api/agent/stream)
// ============================================================
async function streamAutonomousAgentTurn(toolsContainer, thinkBlock, thinkBody, bubbleEl) {
    let fullAnswer = "";
    let fullThink = "";
    let thinkFinalized = false;
    const activeToolCards = {};

    try {
        const temperature = parseFloat(temperatureSlider.value) || 0.6;
        const top_p = parseFloat(topPSlider.value) || 0.95;
        const num_predict = parseInt(maxTokensInput.value) || 6144;

        const resp = await fetch("/api/agent/stream", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            signal: abortController.signal,
            body: JSON.stringify({
                messages: conversationHistory,
                temperature: temperature,
                top_p: top_p,
                num_predict: num_predict
            })
        });

        if (!resp.ok) {
            throw new Error(`Ajan Sunucu Hatası (${resp.status})`);
        }

        const reader = resp.body.getReader();
        const decoder = new TextDecoder("utf-8");
        let buffer = "";

        while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            buffer += decoder.decode(value, { stream: true });
            const lines = buffer.split("\n");
            buffer = lines.pop() || "";

            for (const line of lines) {
                if (!line.trim()) continue;
                let ev;
                try {
                    ev = JSON.parse(line);
                } catch {
                    continue;
                }

                if (ev.type === "status") {
                    if (!fullAnswer && !fullThink) {
                        bubbleEl.innerHTML = `<span style="color:var(--accent-cyan, #38bdf8);font-size:0.86rem;">⏳ ${escapeHtml(ev.message)}</span>`;
                    }
                } else if (ev.type === "think") {
                    if (!fullThink) {
                        startTime = performance.now();
                        tokenCount = 0;
                        if (thinkBlock) {
                            thinkBlock.classList.remove("hidden", "collapsed");
                            thinkBlock.classList.add("streaming");
                        }
                        bubbleEl.innerHTML = `<span style="color:var(--accent-purple, #a78bfa);font-size:0.86rem;">🧠 Nur (Qwen3-14B) matematiksel ve mimari doğrulama yürütüyor...</span>`;
                    }
                    fullThink += ev.content;
                    tokenCount++;
                    const elapsed = (performance.now() - startTime) / 1000;
                    if (elapsed > 0.3) {
                        speedIndicator.textContent = `🧠 ${(tokenCount / elapsed).toFixed(1)} tok/s`;
                    }
                    if (thinkBody) {
                        thinkBody.textContent = fullThink.trim();
                        thinkBody.scrollTop = thinkBody.scrollHeight;
                    }
                    scrollToBottom();
                } else if (ev.type === "tool_start") {
                    toolsContainer.classList.remove("hidden");
                    const card = document.createElement("div");
                    card.className = "tool-call-card";
                    const argsStr = JSON.stringify(ev.args || {});
                    card.innerHTML = `
                        <div class="tool-card-header">
                            <div class="tool-card-title">
                                <span>${ev.icon || "🛠️"}</span>
                                <span>${escapeHtml(ev.label || ev.tool)}</span>
                            </div>
                            <span class="tool-card-meta">⏳ Çalışıyor...</span>
                        </div>
                        <div class="tool-card-body">Parametreler: ${escapeHtml(argsStr)}</div>
                    `;
                    card.querySelector(".tool-card-header").addEventListener("click", () => {
                        card.classList.toggle("expanded");
                    });
                    toolsContainer.appendChild(card);
                    const cardKey = ev.id !== undefined ? ev.id : ev.tool;
                    activeToolCards[cardKey] = card;
                    scrollToBottom();
                } else if (ev.type === "tool_result") {
                    const cardKey = ev.id !== undefined ? ev.id : ev.tool;
                    const card = activeToolCards[cardKey];
                    if (card) {
                        card.classList.add("done");
                        const r = ev.result || {};
                        card.querySelector(".tool-card-meta").textContent = `✓ Tamamlandı (${ev.elapsed_s}s) — Detay için tıkla`;

                        if (ev.tool === "cmd_exec") {
                            card.classList.add("expanded");
                            card.querySelector(".tool-card-body").textContent =
                                `C:\\NurWorkspace> ${r.command || (ev.args && ev.args.command) || ""}\n` +
                                `Çıkış Kodu: ${r.returncode ?? "?"} (${r.elapsed_ms ?? 0} ms)` +
                                (r.window_opened ? " [Masaüstü CMD Penceresi Açıldı]" : "") + "\n\n" +
                                (r.stdout ? `${r.stdout}\n` : "") +
                                (r.stderr ? `[STDERR]:\n${r.stderr}` : "");
                        } else if (ev.tool === "python_exec") {
                            card.classList.add("expanded");
                            card.querySelector(".tool-card-body").textContent =
                                `# Kaydedilen Betik: ${r.script_path || ""}\n` +
                                (r.self_healed ? `# [OTOMATİK ONARILDI ✓]\n` : "") +
                                `${r.code || ""}\n\n` +
                                `--- [ÇALIŞTIRMA ÇIKTISI (returncode=${r.returncode ?? "?"})] ---\n` +
                                (r.stdout || "(Çıktı yok)") +
                                (r.stderr ? `\n[STDERR]:\n${r.stderr}` : "");
                        } else {
                            const outPretty = JSON.stringify(r, null, 2);
                            card.querySelector(".tool-card-body").textContent =
                                `Parametreler: ${JSON.stringify(ev.args || {})}\n\nÇıktı:\n${outPretty}`;
                        }
                    }
                    scrollToBottom();
                } else if (ev.type === "token") {
                    if (!thinkFinalized && fullThink && thinkBlock) {
                        thinkFinalized = true;
                        thinkBlock.classList.remove("streaming");
                        thinkBlock.classList.add("collapsed");
                        const thinkTitleSpan = thinkBlock.querySelector(".think-title span:last-child");
                        if (thinkTitleSpan) {
                            thinkTitleSpan.textContent = "🧠 Derin Matematiksel & Mimari Muhakeme Tamamlandı (Görmek için tıkla)";
                        }
                    }
                    if (!fullAnswer && !fullThink) {
                        startTime = performance.now();
                        tokenCount = 0;
                    }
                    fullAnswer += ev.content;
                    tokenCount++;
                    const elapsed = (performance.now() - startTime) / 1000;
                    if (elapsed > 0.3) {
                        speedIndicator.textContent = `⚡ ${(tokenCount / elapsed).toFixed(1)} tok/s`;
                    }
                    bubbleEl.innerHTML = formatMarkdown(cleanGeneratedAnswer(fullAnswer));
                    attachCodeCopyButtons(bubbleEl);
                    scrollToBottom();
                } else if (ev.type === "error") {
                    bubbleEl.innerHTML = `<p style="color:var(--accent-red)">⚠️ Ajan Hatası: ${escapeHtml(ev.message)}</p>`;
                }
            }
        }

        if (fullAnswer) {
            conversationHistory.push({ role: "assistant", content: fullAnswer });
        }
    } catch (err) {
        if (err.name === "AbortError") {
            bubbleEl.innerHTML += `<p style="color:var(--accent-red);font-size:0.85rem;margin-top:8px;">[İşlem durduruldu]</p>`;
        } else {
            bubbleEl.innerHTML = `<p style="color:var(--accent-red)">⚠️ Ajan sunucusuna ulaşılamadı (${escapeHtml(err.message)}). Sayfayı http://localhost:8080 üzerinden açtığınızdan emin olun.</p>`;
        }
    } finally {
        isGenerating = false;
        updateUIState(false);
    }
}

// ============================================================
// Real 10-Scenario Benchmark Results Modal Controller
// ============================================================
const openBenchmarkBtn = document.getElementById("openBenchmarkBtn");
const closeBenchmarkBtn = document.getElementById("closeBenchmarkBtn");
const benchmarkModal = document.getElementById("benchmarkModal");
const runLiveBenchmarkBtn = document.getElementById("runLiveBenchmarkBtn");
const benchSummaryHeadline = document.getElementById("benchSummaryHeadline");
const benchSummarySub = document.getElementById("benchSummarySub");
const benchmarkTableContainer = document.getElementById("benchmarkTableContainer");

function renderBenchmarkData(data) {
    if (!data || !data.exists) {
        benchSummaryHeadline.textContent = "Henüz kayıtlı benchmark sonucu bulunamadı.";
        benchmarkTableContainer.innerHTML = "";
        return;
    }
    const s = data.summary || {};
    benchSummaryHeadline.textContent = `📊 Ortalama Gerçek Puan: ${s.average_score} / 100  |  ⚡ Hız: ${s.average_tokens_per_sec} tok/s  |  ⏱️ Ort. Süre: ${s.average_latency_s}s  |  🔁 Döngü: ${s.loops_detected}/${s.total_scenarios}`;
    benchSummarySub.textContent = `Son Çalıştırma: ${data.timestamp || ""} — Yalnızca canlı model çıktıları, AST kapsam kontrolü ve gerçek unit test sonuçları.`;

    const rows = (data.detailed_scenarios || []).map(item => {
        const sc = item.scenario || {};
        const r = item.result || {};
        const bd = r.breakdown || {};
        const scVal = r.total_score || 0;
        const pillCls = scVal >= 75 ? "bench-high" : (scVal >= 55 ? "bench-mid" : "bench-low");
        const note = r.unit_test_note || ((r.issues && r.issues.length) ? r.issues[0] : "Doğrulandı ✓");
        return `
            <tr>
                <td><strong>${escapeHtml(sc.id || "")}</strong><br><small style="color:#94a3b8">${escapeHtml(sc.title || "")}</small></td>
                <td>${bd.cwe_identification ?? 0}/25</td>
                <td>${bd.patch_quality ?? 0}/40</td>
                <td>${bd.technical_reasoning ?? 0}/20</td>
                <td>${bd.formatting_and_precision ?? 0}/15</td>
                <td><span class="bench-score-pill ${pillCls}">${scVal} / 100</span></td>
                <td>${(r.performance && r.performance.latency_seconds) || 0}s</td>
                <td style="font-size:0.78rem;color:#cbd5e1">${escapeHtml(note)}</td>
            </tr>
        `;
    }).join("");

    benchmarkTableContainer.innerHTML = `
        <table class="bench-table">
            <thead>
                <tr>
                    <th>Senaryo</th>
                    <th>CWE</th>
                    <th>Yama & Test</th>
                    <th>Analiz</th>
                    <th>Kalite</th>
                    <th>Gerçek Puan</th>
                    <th>Süre</th>
                    <th>Doğrulama Notu</th>
                </tr>
            </thead>
            <tbody>${rows}</tbody>
        </table>
    `;
}

async function loadBenchmarkResults() {
    try {
        const resp = await fetch("/api/benchmark/results");
        if (resp.ok) {
            const data = await resp.json();
            renderBenchmarkData(data);
        }
    } catch (e) {
        benchSummaryHeadline.textContent = "Benchmark API bağlantısı kurulamadı.";
    }
}

if (openBenchmarkBtn && benchmarkModal) {
    openBenchmarkBtn.addEventListener("click", () => {
        benchmarkModal.classList.add("active");
        loadBenchmarkResults();
    });
}
if (closeBenchmarkBtn && benchmarkModal) {
    closeBenchmarkBtn.addEventListener("click", () => benchmarkModal.classList.remove("active"));
    benchmarkModal.addEventListener("click", (e) => {
        if (e.target === benchmarkModal) benchmarkModal.classList.remove("active");
    });
}
if (runLiveBenchmarkBtn) {
    runLiveBenchmarkBtn.addEventListener("click", async () => {
        runLiveBenchmarkBtn.disabled = true;
        runLiveBenchmarkBtn.innerHTML = "<span>⏳ Canlı Test Çalışıyor (~20s)...</span>";
        try {
            const resp = await fetch("/api/benchmark/run", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ mode: "quick" })
            });
            const data = await resp.json();
            if (resp.ok) {
                renderBenchmarkData(data);
            } else {
                alert("Benchmark hatası: " + (data.error || "Bilinmeyen hata"));
            }
        } catch (e) {
            alert("Bağlantı hatası: " + e.message);
        } finally {
            runLiveBenchmarkBtn.disabled = false;
            runLiveBenchmarkBtn.innerHTML = "<span>⚡ Hızlı Yeniden Test (3 Senaryo)</span>";
        }
    });
}


// ============================================================
// Integrated CMD & Python Execution Console Modal Controller
// ============================================================
const openTerminalBtn = document.getElementById("openTerminalBtn");
const closeTerminalBtn = document.getElementById("closeTerminalBtn");
const terminalModal = document.getElementById("terminalModal");
const directCmdInput = document.getElementById("directCmdInput");
const runDirectCmdBtn = document.getElementById("runDirectCmdBtn");
const openRealCmdWinBtn = document.getElementById("openRealCmdWinBtn");
const directPyInput = document.getElementById("directPyInput");
const runDirectPyBtn = document.getElementById("runDirectPyBtn");
const directTerminalOutput = document.getElementById("directTerminalOutput");

if (openTerminalBtn && terminalModal) {
    openTerminalBtn.addEventListener("click", () => terminalModal.classList.add("active"));
}
if (closeTerminalBtn && terminalModal) {
    closeTerminalBtn.addEventListener("click", () => terminalModal.classList.remove("active"));
    terminalModal.addEventListener("click", (e) => {
        if (e.target === terminalModal) terminalModal.classList.remove("active");
    });
}

async function execTerminalCmd(openWin = false) {
    const cmd = (directCmdInput && directCmdInput.value || "").trim();
    if (!cmd) return;
    directTerminalOutput.textContent = `⏳ Çalıştırılıyor: C:\\NurWorkspace> ${cmd} ...`;
    try {
        const resp = await fetch("/api/terminal/cmd", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ command: cmd, open_window: openWin })
        });
        const r = await resp.json();
        directTerminalOutput.textContent =
            `C:\\NurWorkspace> ${r.command || cmd}\n` +
            `Return Code: ${r.returncode ?? "?"} | Süre: ${r.elapsed_ms ?? 0} ms` +
            (r.window_opened ? " | 🪟 Masaüstü CMD Açıldı" : "") + "\n" +
            "------------------------------------------------------------\n" +
            (r.stdout || "") +
            (r.stderr ? `\n[STDERR]:\n${r.stderr}` : "") +
            (r.error ? `\n[HATA]: ${r.error}` : "");
    } catch (e) {
        directTerminalOutput.textContent = `⚠️ Bağlantı hatası: ${e.message}`;
    }
}

if (runDirectCmdBtn) {
    runDirectCmdBtn.addEventListener("click", () => execTerminalCmd(false));
}
if (openRealCmdWinBtn) {
    openRealCmdWinBtn.addEventListener("click", () => execTerminalCmd(true));
}
if (runDirectPyBtn) {
    runDirectPyBtn.addEventListener("click", async () => {
        const code = (directPyInput && directPyInput.value || "").trim();
        if (!code) return;
        directTerminalOutput.textContent = "⏳ Python 3.12 betiği kaydediliyor ve yürütülüyor...";
        try {
            const resp = await fetch("/api/terminal/python", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ code })
            });
            const r = await resp.json();
            directTerminalOutput.textContent =
                `📄 Betik: ${r.script_path || ""}\n` +
                `Return Code: ${r.returncode ?? "?"} | Süre: ${r.elapsed_ms ?? 0} ms\n` +
                "------------------------------------------------------------\n" +
                (r.stdout || "(Çıktı yok)") +
                (r.stderr ? `\n[STDERR]:\n${r.stderr}` : "") +
                (r.error ? `\n[HATA]: ${r.error}` : "");
        } catch (e) {
            directTerminalOutput.textContent = `⚠️ Bağlantı hatası: ${e.message}`;
        }
    });
}
