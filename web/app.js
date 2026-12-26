/**
 * Nur v0.1 — Minimal Antigravity-Style Workspace Client
 * Clean editorial layout, collapsible "Thought for Xs" reasoning, inline tool steps,
 * multi-conversation persistence, and zero visual clutter.
 */

const STORAGE_KEY = "nur_v01_conversations";

let conversations = [];
let activeConvId = null;
let agentToolsEnabled = true;
let isGenerating = false;
let abortController = null;

// DOM references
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
const speedReadout = document.getElementById("speedReadout");
const modeToggleBtn = document.getElementById("modeToggleBtn");
const modeDot = document.getElementById("modeDot");
const modeLabel = document.getElementById("modeLabel");
const insertCodeBtn = document.getElementById("insertCodeBtn");
const exportBtn = document.getElementById("exportBtn");

// Settings
const settingsBtn = document.getElementById("settingsBtn");
const closeSettingsBtn = document.getElementById("closeSettingsBtn");
const settingsModal = document.getElementById("settingsModal");
const tempInput = document.getElementById("tempInput");
const tempVal = document.getElementById("tempVal");
const topPInput = document.getElementById("topPInput");
const topPVal = document.getElementById("topPVal");
const maxTokInput = document.getElementById("maxTokInput");
const maxTokVal = document.getElementById("maxTokVal");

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
        const label = (lang || "code").trim().toLowerCase();
        codeBlocks.push(
            `<div class="code-card">` +
                `<div class="code-head"><span>${escapeHtml(label)}</span><button class="copy-code-btn" type="button">Copy</button></div>` +
                `<pre><code>${escapeHtml(code.replace(/\n$/, ""))}</code></pre>` +
            `</div>`
        );
        return `\x00CODEBLOCK_${idx}\x00`;
    });

    text = escapeHtml(text);

    // Inline code
    text = text.replace(/`([^`\n]+)`/g, '<code class="inline-code">$1</code>');
    // Headings
    text = text.replace(/^####\s+(.+)$/gm, "<h4>$1</h4>");
    text = text.replace(/^###\s+(.+)$/gm, "<h3>$1</h3>");
    text = text.replace(/^##\s+(.+)$/gm, "<h2>$1</h2>");
    text = text.replace(/^#\s+(.+)$/gm, "<h1>$1</h1>");
    // Bold & italic
    text = text.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
    text = text.replace(/\*([^*\n]+)\*/g, "<em>$1</em>");
    // Blockquotes
    text = text.replace(/^&gt;\s?(.+)$/gm, "<blockquote>$1</blockquote>");
    // Bullet lists
    text = text.replace(/^(?:-|\*)\s+(.+)$/gm, "<li>$1</li>");
    text = text.replace(/(<li>[\s\S]*?<\/li>)/g, "<ul>$1</ul>");
    text = text.replace(/<\/ul>\s*<ul>/g, "");

    // Paragraphs
    const blocks = text.split(/\n{2,}/);
    text = blocks.map(b => {
        const t = b.trim();
        if (!t) return "";
        if (/^<(h[1-4]|ul|ol|blockquote|div)/.test(t) || /^\x00CODEBLOCK_\d+\x00$/.test(t)) {
            return t;
        }
        return `<p>${t.replace(/\n/g, "<br>")}</p>`;
    }).join("\n");

    // Restore code blocks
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
            btn.textContent = "Copied";
            setTimeout(() => { btn.textContent = "Copy"; }, 1400);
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
        const conv = { id: uid(), title: "New Conversation", turns: [], updatedAt: Date.now() };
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
        row.innerHTML = `<span class="conv-item-title">${escapeHtml(c.title)}</span><button class="conv-del-btn" title="Sil">×</button>`;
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
    convTitle.textContent = conv ? conv.title : "New Conversation";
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
                els.thoughtLabel.textContent = turn.thinkSeconds ? `Thought for ${turn.thinkSeconds}s` : "Thought";
                els.thoughtBody.textContent = turn.think;
            }
            if (turn.tools && turn.tools.length) {
                els.toolsList.classList.remove("hidden");
                turn.tools.forEach(t => {
                    const step = createToolStepDom(t.label, true, t.elapsed);
                    step.querySelector(".tool-step-body").textContent = t.output || "";
                    els.toolsList.appendChild(step);
                });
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
        <div class="tools-list hidden"></div>
        <div class="thought-wrap hidden">
            <button class="thought-toggle" type="button">
                <span class="thought-label">Thinking...</span>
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
    thoughtToggle.addEventListener("click", () => thoughtWrap.classList.toggle("open"));

    chatColumn.appendChild(wrap);
    return {
        wrap,
        toolsList: wrap.querySelector(".tools-list"),
        thoughtWrap,
        thoughtLabel: wrap.querySelector(".thought-label"),
        thoughtBody: wrap.querySelector(".thought-body"),
        prose: wrap.querySelector(".assistant-prose"),
    };
}

function createToolStepDom(label, done = false, elapsed = "") {
    const el = document.createElement("div");
    el.className = "tool-step" + (done ? " done" : "");
    const meta = done && elapsed ? ` · ${elapsed}s` : (done ? "" : "...");
    el.innerHTML = `
        <div class="tool-step-head">
            <span class="tool-dot"></span>
            <span class="tool-step-title">${escapeHtml(label)}${escapeHtml(meta)}</span>
            <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <polyline points="9 18 15 12 9 6"/>
            </svg>
        </div>
        <div class="tool-step-body"></div>
    `;
    el.querySelector(".tool-step-head").addEventListener("click", () => el.classList.toggle("open"));
    return el;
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
        setTimeout(() => { speedReadout.textContent = ""; }, 2500);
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
    scrollToBottom();
    setGeneratingState(true);
    abortController = new AbortController();

    const apiMessages = conv.turns.map(t => ({ role: t.role, content: t.content }));
    if (!agentToolsEnabled) {
        // Prepend lightweight chat-only hint so plan_tools skips external scans unless code/crypto needed
        apiMessages[apiMessages.length - 1] = { role: "user", content: text };
    }

    let fullThink = "";
    let fullAnswer = "";
    let thinkStart = 0;
    let thinkSecs = 0;
    let genStart = performance.now();
    let tokCount = 0;
    const savedTools = [];
    const liveToolMap = {};

    try {
        const resp = await fetch("/api/agent/stream", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            signal: abortController.signal,
            body: JSON.stringify({
                messages: apiMessages,
                temperature: parseFloat(tempInput.value) || 0.2,
                top_p: parseFloat(topPInput.value) || 0.9,
                num_predict: parseInt(maxTokInput.value, 10) || 4096,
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
                    els.toolsList.classList.remove("hidden");
                    const label = ev.label || ev.tool || "Tool";
                    const stepEl = createToolStepDom(label, false);
                    stepEl.querySelector(".tool-step-body").textContent = JSON.stringify(ev.args || {}, null, 2);
                    els.toolsList.appendChild(stepEl);
                    liveToolMap[ev.id ?? ev.tool] = { el: stepEl, label };
                    scrollToBottom();
                } else if (ev.type === "tool_result") {
                    const entry = liveToolMap[ev.id ?? ev.tool];
                    if (entry) {
                        entry.el.classList.add("done");
                        entry.el.querySelector(".tool-step-title").textContent = `${entry.label} · ${ev.elapsed_s ?? 0}s`;
                        const r = ev.result || {};
                        const outTxt = r.stdout
                            ? `${r.code ? r.code + "\n\n---\n" : ""}${r.stdout}${r.stderr ? "\n" + r.stderr : ""}`
                            : JSON.stringify(r, null, 2);
                        entry.el.querySelector(".tool-step-body").textContent = outTxt;
                        savedTools.push({ label: entry.label, elapsed: ev.elapsed_s ?? 0, output: outTxt });
                    }
                } else if (ev.type === "think" || ev.type === "thinking") {
                    if (!fullThink) {
                        thinkStart = performance.now();
                        genStart = thinkStart;
                        els.thoughtWrap.classList.remove("hidden");
                        els.thoughtWrap.classList.add("open", "streaming");
                    }
                    fullThink += ev.content || "";
                    tokCount++;
                    const dt = (performance.now() - genStart) / 1000;
                    if (dt > 0.35) speedReadout.textContent = `${(tokCount / dt).toFixed(1)} tok/s`;
                    els.thoughtLabel.textContent = `Thinking...`;
                    els.thoughtBody.textContent = fullThink.trim();
                    els.thoughtBody.scrollTop = els.thoughtBody.scrollHeight;
                    scrollToBottom();
                } else if (ev.type === "token") {
                    if (fullThink && !thinkSecs) {
                        thinkSecs = Math.max(1, Math.round((performance.now() - thinkStart) / 1000));
                        els.thoughtWrap.classList.remove("streaming", "open");
                        els.thoughtLabel.textContent = `Thought for ${thinkSecs}s`;
                    }
                    fullAnswer += ev.content || "";
                    tokCount++;
                    const dt = (performance.now() - genStart) / 1000;
                    if (dt > 0.35) speedReadout.textContent = `${(tokCount / dt).toFixed(1)} tok/s`;
                    els.prose.innerHTML = renderMarkdown(fullAnswer);
                    bindCopyButtons(els.prose);
                    scrollToBottom();
                } else if (ev.type === "error") {
                    els.prose.innerHTML = `<p style="color:#f87171">${escapeHtml(ev.message || "Bir hata oluştu.")}</p>`;
                }
            }
        }

        if (fullThink && !thinkSecs) {
            thinkSecs = Math.max(1, Math.round((performance.now() - thinkStart) / 1000));
            els.thoughtWrap.classList.remove("streaming");
            els.thoughtLabel.textContent = `Thought for ${thinkSecs}s`;
        }

        conv.turns.push({
            role: "assistant",
            content: fullAnswer,
            think: fullThink.trim(),
            thinkSeconds: thinkSecs,
            tools: savedTools,
        });
        conv.updatedAt = Date.now();
        saveConversations();
    } catch (err) {
        if (err.name === "AbortError") {
            if (fullAnswer || fullThink) {
                conv.turns.push({ role: "assistant", content: fullAnswer || "[Durduruldu]", think: fullThink.trim(), thinkSeconds: thinkSecs, tools: savedTools });
                saveConversations();
            }
        } else {
            els.prose.innerHTML = `<p style="color:#f87171">Bağlantı hatası: ${escapeHtml(err.message)}</p>`;
        }
    } finally {
        els.thoughtWrap.classList.remove("streaming");
        setGeneratingState(false);
    }
}

// Event Listeners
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
    promptInput.style.height = Math.min(promptInput.scrollHeight, 200) + "px";
    if (!isGenerating) sendBtn.disabled = !promptInput.value.trim();
});

promptInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) {
        e.preventDefault();
        if (!isGenerating && promptInput.value.trim()) sendMessage();
    }
});

sendBtn.addEventListener("click", sendMessage);

modeToggleBtn.addEventListener("click", () => {
    agentToolsEnabled = !agentToolsEnabled;
    modeLabel.textContent = agentToolsEnabled ? "Agent" : "Chat";
    modeDot.classList.toggle("chat-only", !agentToolsEnabled);
});

insertCodeBtn.addEventListener("click", () => {
    const start = promptInput.selectionStart || promptInput.value.length;
    const snippet = (promptInput.value ? "\n" : "") + "```\n\n```";
    promptInput.value = promptInput.value.slice(0, start) + snippet + promptInput.value.slice(start);
    promptInput.focus();
    const cursor = start + snippet.length - 4;
    promptInput.setSelectionRange(cursor, cursor);
    promptInput.dispatchEvent(new Event("input"));
});

document.querySelectorAll(".suggestion-chip").forEach(chip => {
    chip.addEventListener("click", () => {
        if (isGenerating) return;
        promptInput.value = chip.getAttribute("data-prompt") || "";
        promptInput.dispatchEvent(new Event("input"));
        sendMessage();
    });
});

exportBtn.addEventListener("click", () => {
    const conv = getActiveConv();
    if (!conv || !conv.turns.length) return;
    const md = conv.turns.map(t => `### ${t.role === "user" ? "User" : "Nur v0.1"}\n\n${t.content}\n`).join("\n---\n\n");
    const blob = new Blob([md], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${conv.title.replace(/[^a-z0-9_-]+/gi, "_").toLowerCase() || "nur_chat"}.md`;
    a.click();
    URL.revokeObjectURL(url);
});

settingsBtn.addEventListener("click", () => settingsModal.classList.remove("hidden"));
closeSettingsBtn.addEventListener("click", () => settingsModal.classList.add("hidden"));
settingsModal.addEventListener("click", (e) => { if (e.target === settingsModal) settingsModal.classList.add("hidden"); });

tempInput.addEventListener("input", () => { tempVal.textContent = tempInput.value; });
topPInput.addEventListener("input", () => { topPVal.textContent = topPInput.value; });
maxTokInput.addEventListener("input", () => { maxTokVal.textContent = maxTokInput.value; });

// Also strip noisy emoji telemetry headers from backend if any
loadConversations();
