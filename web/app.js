/**
 * Nur — Sade, Kullanıcı Dostu Sohbet Arayüzü
 * Sıfır teknik karmaşa, sıfır ham JSON, varsayılan olarak kapalı düşünme satırı.
 */

const STORAGE_KEY = "nur_simple_conversations_v5";

let conversations = [];
let activeConvId = null;
let isGenerating = false;
let abortController = null;

const sidebar = document.getElementById("sidebar");
const collapseSidebarBtn = document.getElementById("collapseSidebarBtn");
const openSidebarBtn = document.getElementById("openSidebarBtn");
const newChatBtn = document.getElementById("newChatBtn");
const convList = document.getElementById("convList");
const convTitle = document.getElementById("convTitle");
const chatScroll = document.getElementById("chatScroll");
const chatColumn = document.getElementById("chatColumn");
const emptyState = document.getElementById("emptyState");
const promptInput = document.getElementById("promptInput");
const sendBtn = document.getElementById("sendBtn");
const sendIcon = document.getElementById("sendIcon");
const stopIcon = document.getElementById("stopIcon");

function uid() {
    return Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
}

function escapeHtml(str) {
    return String(str || "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;");
}

function renderMarkdown(md) {
    if (!md) return "";
    const codeBlocks = [];
    let text = md.replace(/```([a-zA-Z0-9_+#-]*)\n([\s\S]*?)```/g, (_, lang, code) => {
        const idx = codeBlocks.length;
        const label = (lang || "kod").trim().toLowerCase();
        codeBlocks.push(
            `<div class="code-card">` +
                `<div class="code-head"><span>${escapeHtml(label)}</span><button class="copy-code-btn" type="button">Kopyala</button></div>` +
                `<pre><code>${escapeHtml(code.replace(/\n$/, ""))}</code></pre>` +
            `</div>`
        );
        return `\x00CODEBLOCK_${idx}\x00`;
    });

    text = escapeHtml(text);
    text = text.replace(/`([^`\n]+)`/g, '<code class="inline-code">$1</code>');
    text = text.replace(/^####\s+(.+)$/gm, "<h4>$1</h4>");
    text = text.replace(/^###\s+(.+)$/gm, "<h3>$1</h3>");
    text = text.replace(/^##\s+(.+)$/gm, "<h2>$1</h2>");
    text = text.replace(/^#\s+(.+)$/gm, "<h1>$1</h1>");
    text = text.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
    text = text.replace(/\*([^*\n]+)\*/g, "<em>$1</em>");
    text = text.replace(/^&gt;\s?(.+)$/gm, "<blockquote>$1</blockquote>");
    text = text.replace(/^(?:-|\*)\s+(.+)$/gm, '<li class="ul-li">$1</li>');
    text = text.replace(/(<li class="ul-li">[\s\S]*?<\/li>)/g, "<ul>$1</ul>");
    text = text.replace(/<\/ul>\s*<ul>/g, "");
    text = text.replace(/^\d+\.\s+(.+)$/gm, '<li class="ol-li">$1</li>');
    text = text.replace(/(<li class="ol-li">[\s\S]*?<\/li>)/g, "<ol>$1</ol>");
    text = text.replace(/<\/ol>\s*<ol>/g, "");

    const blocks = text.split(/\n{2,}/);
    text = blocks.map(b => {
        const t = b.trim();
        if (!t) return "";
        if (/^<(h[1-4]|ul|ol|blockquote|div)/.test(t) || /^\x00CODEBLOCK_\d+\x00$/.test(t)) {
            return t;
        }
        return `<p>${t.replace(/\n/g, "<br>")}</p>`;
    }).join("\n");

    text = text.replace(/\x00CODEBLOCK_(\d+)\x00/g, (_, i) => codeBlocks[Number(i)] || "");
    return text;
}

function bindCopyButtons(container) {
    container.querySelectorAll(".copy-code-btn").forEach(btn => {
        if (btn.dataset.bound) return;
        btn.dataset.bound = "1";
        btn.addEventListener("click", () => {
            const codeEl = btn.closest(".code-card")?.querySelector("code");
            if (!codeEl) return;
            navigator.clipboard.writeText(codeEl.textContent || "");
            btn.textContent = "Kopyalandı";
            setTimeout(() => { btn.textContent = "Kopyala"; }, 1400);
        });
    });
}

function loadConversations() {
    try {
        conversations = JSON.parse(localStorage.getItem(STORAGE_KEY) || "[]");
    } catch {
        conversations = [];
    }
    if (!conversations.length) {
        createNewConversation(false);
    } else {
        activeConvId = conversations[0].id;
    }
    renderSidebar();
    renderActiveConversation();
}

function saveConversations() {
    try {
        localStorage.setItem(STORAGE_KEY, JSON.stringify(conversations.slice(0, 40)));
    } catch {}
}

function getActiveConv() {
    return conversations.find(c => c.id === activeConvId) || conversations[0];
}

function createNewConversation(render = true) {
    if (isGenerating) return;
    const existingEmpty = conversations.find(c => c.turns.length === 0);
    if (existingEmpty) {
        activeConvId = existingEmpty.id;
    } else {
        const conv = { id: uid(), title: "Yeni Sohbet", turns: [], updatedAt: Date.now() };
        conversations.unshift(conv);
        activeConvId = conv.id;
        saveConversations();
    }
    if (render) {
        renderSidebar();
        renderActiveConversation();
        promptInput.focus();
    }
}

function deleteConversation(id, ev) {
    ev.stopPropagation();
    if (isGenerating) return;
    conversations = conversations.filter(c => c.id !== id);
    if (!conversations.length) {
        createNewConversation(false);
    } else if (activeConvId === id) {
        activeConvId = conversations[0].id;
    }
    saveConversations();
    renderSidebar();
    renderActiveConversation();
}

function renderSidebar() {
    convList.innerHTML = "";
    conversations.forEach(c => {
        const row = document.createElement("div");
        row.className = "conv-item" + (c.id === activeConvId ? " active" : "");
        row.innerHTML = `<span class="conv-item-title">${escapeHtml(c.title)}</span><button class="conv-del-btn" type="button" title="Sohbeti sil">×</button>`;
        row.addEventListener("click", () => {
            if (isGenerating || activeConvId === c.id) return;
            activeConvId = c.id;
            renderSidebar();
            renderActiveConversation();
        });
        row.querySelector(".conv-del-btn").addEventListener("click", (e) => deleteConversation(c.id, e));
        convList.appendChild(row);
    });
}

function renderActiveConversation() {
    const conv = getActiveConv();
    convTitle.textContent = conv ? conv.title : "Yeni Sohbet";
    chatColumn.querySelectorAll(".turn-user, .turn-assistant").forEach(el => el.remove());

    if (!conv || conv.turns.length === 0) {
        emptyState.classList.remove("hidden");
        return;
    }
    emptyState.classList.add("hidden");

    conv.turns.forEach(turn => {
        if (turn.role === "user") {
            appendUserDom(turn.content);
        } else {
            const els = createAssistantDom();
            if (turn.think) {
                els.thoughtWrap.classList.remove("hidden");
                els.thoughtLabel.textContent = turn.thinkSeconds ? `${turn.thinkSeconds} sn düşünüldü` : "Düşünme süreci";
                els.thoughtBody.textContent = turn.think;
            }
            els.prose.innerHTML = renderMarkdown(turn.content || "");
            bindCopyButtons(els.prose);
        }
    });
    scrollToBottom();
}

function appendUserDom(text) {
    emptyState.classList.add("hidden");
    const wrap = document.createElement("div");
    wrap.className = "turn-user";
    wrap.innerHTML = `<div class="user-bubble">${escapeHtml(text)}</div>`;
    chatColumn.appendChild(wrap);
}

function createAssistantDom() {
    const wrap = document.createElement("div");
    wrap.className = "turn-assistant";
    wrap.innerHTML = `
        <div class="thought-wrap hidden">
            <button class="thought-toggle" type="button">
                <span class="working-dot"></span>
                <span class="thought-label">Düşünüyor...</span>
                <svg class="chev" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <polyline points="9 18 15 12 9 6"/>
                </svg>
            </button>
            <div class="thought-body"></div>
        </div>
        <div class="assistant-prose"></div>
    `;
    const thoughtWrap = wrap.querySelector(".thought-wrap");
    const thoughtToggle = wrap.querySelector(".thought-toggle");
    thoughtToggle.addEventListener("click", () => {
        if (thoughtWrap.dataset.hasThink === "1") {
            thoughtWrap.classList.toggle("open");
        }
    });

    chatColumn.appendChild(wrap);
    return {
        wrap,
        thoughtWrap,
        thoughtLabel: wrap.querySelector(".thought-label"),
        thoughtBody: wrap.querySelector(".thought-body"),
        prose: wrap.querySelector(".assistant-prose"),
    };
}

function scrollToBottom() {
    chatScroll.scrollTop = chatScroll.scrollHeight;
}

function setGeneratingState(active) {
    isGenerating = active;
    if (active) {
        sendBtn.disabled = false;
        sendBtn.classList.add("streaming");
        sendIcon.classList.add("hidden");
        stopIcon.classList.remove("hidden");
    } else {
        sendBtn.classList.remove("streaming");
        stopIcon.classList.add("hidden");
        sendIcon.classList.remove("hidden");
        sendBtn.disabled = !promptInput.value.trim();
    }
}

async function sendMessage() {
    if (isGenerating) {
        if (abortController) abortController.abort();
        return;
    }
    const text = promptInput.value.trim();
    if (!text) return;

    const conv = getActiveConv();
    if (conv.turns.length === 0) {
        conv.title = text.replace(/\s+/g, " ").slice(0, 44);
        convTitle.textContent = conv.title;
    }
    conv.turns.push({ role: "user", content: text });
    conv.updatedAt = Date.now();
    saveConversations();
    renderSidebar();

    promptInput.value = "";
    promptInput.style.height = "auto";
    appendUserDom(text);

    const els = createAssistantDom();
    els.thoughtWrap.classList.remove("hidden");
    els.thoughtWrap.classList.add("working");
    els.thoughtLabel.textContent = "Düşünüyor...";
    scrollToBottom();

    setGeneratingState(true);
    abortController = new AbortController();

    const apiMessages = conv.turns.map(t => ({ role: t.role, content: t.content }));

    let fullThink = "";
    let fullAnswer = "";
    const turnStart = performance.now();
    let thinkStart = turnStart;
    let thinkSecs = 0;

    try {
        const resp = await fetch("/api/agent/stream", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            signal: abortController.signal,
            body: JSON.stringify({
                messages: apiMessages,
                temperature: 0.2,
                top_p: 0.88,
                num_predict: 4096,
            }),
        });

        if (!resp.ok) throw new Error(`HTTP ${resp.status}`);

        const reader = resp.body.getReader();
        const decoder = new TextDecoder("utf-8");
        let buf = "";

        while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            buf += decoder.decode(value, { stream: true });
            const lines = buf.split("\n");
            buf = lines.pop() || "";

            for (const line of lines) {
                if (!line.trim()) continue;
                let ev;
                try { ev = JSON.parse(line); } catch { continue; }

                if (ev.type === "tool_start") {
                    els.thoughtLabel.textContent = `${ev.label || "Kontrol ediliyor"}...`;
                } else if (ev.type === "tool_result") {
                    els.thoughtLabel.textContent = "Yanıt hazırlanıyor...";
                } else if (ev.type === "think" || ev.type === "thinking") {
                    if (!fullThink) {
                        thinkStart = performance.now();
                        els.thoughtWrap.dataset.hasThink = "1";
                    }
                    fullThink += ev.content || "";
                    els.thoughtLabel.textContent = "Düşünüyor...";
                    els.thoughtBody.textContent = fullThink.trim();
                } else if (ev.type === "token") {
                    if (!thinkSecs) {
                        thinkSecs = Math.max(1, Math.round((performance.now() - turnStart) / 1000));
                        els.thoughtWrap.classList.remove("working", "open");
                        if (fullThink.trim()) {
                            els.thoughtLabel.textContent = `${thinkSecs} sn düşünüldü`;
                        } else {
                            els.thoughtWrap.classList.add("hidden");
                        }
                    }
                    fullAnswer += ev.content || "";
                    els.prose.innerHTML = renderMarkdown(fullAnswer);
                    bindCopyButtons(els.prose);
                    scrollToBottom();
                } else if (ev.type === "error") {
                    els.thoughtWrap.classList.add("hidden");
                    els.prose.innerHTML = `<p style="color:#f87171">${escapeHtml(ev.message || "Bir hata oluştu.")}</p>`;
                }
            }
        }

        els.thoughtWrap.classList.remove("working");
        if (fullThink.trim()) {
            if (!thinkSecs) thinkSecs = Math.max(1, Math.round((performance.now() - turnStart) / 1000));
            els.thoughtLabel.textContent = `${thinkSecs} sn düşünüldü`;
        } else {
            els.thoughtWrap.classList.add("hidden");
        }

        conv.turns.push({
            role: "assistant",
            content: fullAnswer,
            think: fullThink.trim(),
            thinkSeconds: thinkSecs,
        });
        conv.updatedAt = Date.now();
        saveConversations();
    } catch (err) {
        els.thoughtWrap.classList.remove("working");
        if (!fullThink.trim()) els.thoughtWrap.classList.add("hidden");
        if (err.name === "AbortError") {
            if (fullAnswer || fullThink) {
                conv.turns.push({
                    role: "assistant",
                    content: fullAnswer || "Yanıt durduruldu.",
                    think: fullThink.trim(),
                    thinkSeconds: thinkSecs,
                });
                saveConversations();
            }
        } else {
            els.prose.innerHTML = `<p style="color:#f87171">Bağlantı kurulamadı. Lütfen sayfayı yenileyip tekrar deneyin.</p>`;
        }
    } finally {
        setGeneratingState(false);
    }
}

collapseSidebarBtn.addEventListener("click", () => {
    sidebar.classList.add("collapsed");
    openSidebarBtn.classList.remove("hidden");
});

openSidebarBtn.addEventListener("click", () => {
    sidebar.classList.remove("collapsed");
    openSidebarBtn.classList.add("hidden");
});

newChatBtn.addEventListener("click", () => createNewConversation(true));

promptInput.addEventListener("input", () => {
    promptInput.style.height = "auto";
    promptInput.style.height = Math.min(promptInput.scrollHeight, 180) + "px";
    if (!isGenerating) sendBtn.disabled = !promptInput.value.trim();
});

promptInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) {
        e.preventDefault();
        if (!isGenerating && promptInput.value.trim()) sendMessage();
    }
});

sendBtn.addEventListener("click", sendMessage);

document.querySelectorAll(".suggestion-chip").forEach(chip => {
    chip.addEventListener("click", () => {
        if (isGenerating) return;
        promptInput.value = chip.getAttribute("data-prompt") || "";
        promptInput.dispatchEvent(new Event("input"));
        sendMessage();
    });
});

loadConversations();
