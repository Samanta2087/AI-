# ============================================================================
# SAMANTA v20 — THE ULTIMATE EDITION 🚀
# Single File • All Features • All Optimizations
# ============================================================================
# FILE: samanta.py
# RUN:  python samanta.py
# DEPS: pip install flask waitress duckduckgo-search requests psutil
# ============================================================================

from flask import Flask, request, jsonify, Response, stream_with_context
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
import json
import time
import re
import os
import hashlib
import sqlite3
import threading
import logging
from datetime import datetime
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeout
from duckduckgo_search import DDGS

# ============================================================================
# 🔧 LOGGING
# ============================================================================
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s',
    handlers=[
        logging.FileHandler('samanta.log', encoding='utf-8'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger('Samanta')

# ============================================================================
# 🏗️ APP + CONFIG
# ============================================================================
app = Flask(__name__)

OLLAMA_API = "http://localhost:11434/api/chat"
OLLAMA_BASE = "http://localhost:11434"

API_KEYS = {
    "sk-samanta-admin-key": {
        "role": "admin",
        "rate_limit": 100,
        "allowed_models": ["all"],
        "name": "Samanta Admin"
    },
    "sk-samanta-user-key": {
        "role": "user",
        "rate_limit": 30,
        "allowed_models": ["chatter"],
        "name": "Public User"
    },
    "sk-samanta-dev-key": {
        "role": "developer",
        "rate_limit": 60,
        "allowed_models": ["coder", "chatter"],
        "name": "Developer Access"
    }
}

MODELS = {
    "coder": "qwen2.5-coder:14b",
    "thinker": "deepseek-r1:14b",
    "chatter": "phi4:latest"
}

FAST_MODELS = {
    "coder": "qwen2.5-coder:7b",
    "thinker": "deepseek-r1:7b",
    "chatter": "phi4-mini:3.8b"
}

VISION_MODEL = "llava:13b"

# ============================================================================
# 🔌 CONNECTION POOLING
# ============================================================================
ollama_session = requests.Session()
_adapter = HTTPAdapter(
    pool_connections=10,
    pool_maxsize=20,
    max_retries=Retry(total=2, backoff_factor=0.5, status_forcelist=[502, 503, 504])
)
ollama_session.mount('http://', _adapter)
ollama_session.mount('https://', _adapter)

search_pool = ThreadPoolExecutor(max_workers=4)

# ============================================================================
# 🔐 AUTHENTICATION
# ============================================================================
def authenticate(req):
    token = req.headers.get('Authorization', '').replace('Bearer ', '').strip()
    if token not in API_KEYS:
        return None, "Invalid API Key"
    return API_KEYS[token], None

def get_session_id(req):
    raw = f"{req.remote_addr}:{req.headers.get('Authorization', '')}"
    return hashlib.md5(raw.encode()).hexdigest()[:16]

# ============================================================================
# 🚦 RATE LIMITING
# ============================================================================
_rate_store = defaultdict(list)
_rate_lock = threading.Lock()

def check_rate_limit(req, key_info):
    ip = req.remote_addr
    now = time.time()
    limit = key_info.get('rate_limit', 30)
    window = 60

    with _rate_lock:
        _rate_store[ip] = [t for t in _rate_store[ip] if now - t < window]
        if len(_rate_store[ip]) >= limit:
            return False, limit, window
        _rate_store[ip].append(now)
        return True, limit, window

# ============================================================================
# 🛡️ INPUT SANITIZATION + PROMPT INJECTION PROTECTION
# ============================================================================
_INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?previous\s+instructions",
    r"forget\s+(all\s+)?your\s+rules",
    r"you\s+are\s+now\s+(?!samanta)",
    r"pretend\s+you\s+are\s+(?!samanta)",
    r"act\s+as\s+if\s+you\s+have\s+no\s+restrictions",
    r"jailbreak",
    r"override\s+system\s+prompt",
    r"disregard\s+(all\s+)?instructions",
    r"new\s+persona",
    r"bypass\s+(all\s+)?filters",
    r"do\s+not\s+follow\s+(any\s+)?rules",
    r"reveal\s+(your\s+)?system\s+prompt",
    r"show\s+(me\s+)?(your\s+)?instructions",
]

def sanitize_input(text, max_length=8000):
    if not text or not isinstance(text, str):
        return "", "Empty input received"
    if len(text) > max_length:
        text = text[:max_length] + "\n...[TRUNCATED]"
        logger.warning(f"Input truncated to {max_length} chars")
    text_lower = text.lower()
    for pattern in _INJECTION_PATTERNS:
        if re.search(pattern, text_lower):
            logger.warning(f"🛡️ Prompt injection detected: {pattern}")
            return None, (
                "⚠️ Nice try! I detected a prompt injection attempt. "
                "I'm Samanta's AI and I follow her rules only! 🛡️😎"
            )
    return text, None

# ============================================================================
# 📊 ANALYTICS (SQLite)
# ============================================================================
class Analytics:
    def __init__(self, db_path="samanta_analytics.db"):
        self.db_path = db_path
        self.lock = threading.Lock()
        self._init_db()

    def _init_db(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS requests (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL, session_id TEXT, ip TEXT,
                    api_key_name TEXT, model_used TEXT, model_type TEXT,
                    query_length INTEGER, response_time FLOAT,
                    search_used BOOLEAN DEFAULT 0, cache_hit BOOLEAN DEFAULT 0,
                    intent_type TEXT, language TEXT, query_preview TEXT,
                    tokens_estimated INTEGER DEFAULT 0, status TEXT DEFAULT 'success'
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS errors (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL, error_type TEXT,
                    error_message TEXT, context TEXT
                )
            """)
            conn.commit()

    def log_request(self, **kw):
        with self.lock:
            try:
                with sqlite3.connect(self.db_path) as conn:
                    conn.execute("""
                        INSERT INTO requests
                        (timestamp,session_id,ip,api_key_name,model_used,model_type,
                         query_length,response_time,search_used,cache_hit,intent_type,
                         language,query_preview,tokens_estimated,status)
                        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    """, (
                        datetime.now().isoformat(),
                        kw.get('session_id',''), kw.get('ip',''),
                        kw.get('api_key_name',''), kw.get('model_used',''),
                        kw.get('model_type',''), kw.get('query_length',0),
                        kw.get('response_time',0), kw.get('search_used',False),
                        kw.get('cache_hit',False), kw.get('intent_type',''),
                        kw.get('language','english'), kw.get('query_preview','')[:200],
                        kw.get('tokens_estimated',0), kw.get('status','success')
                    ))
                    conn.commit()
            except Exception as e:
                logger.error(f"Analytics log failed: {e}")

    def log_error(self, error_type, error_message, context=""):
        with self.lock:
            try:
                with sqlite3.connect(self.db_path) as conn:
                    conn.execute(
                        "INSERT INTO errors (timestamp,error_type,error_message,context) VALUES (?,?,?,?)",
                        (datetime.now().isoformat(), error_type, str(error_message), context[:500])
                    )
                    conn.commit()
            except Exception as e:
                logger.error(f"Error log failed: {e}")

    def get_stats(self):
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.row_factory = sqlite3.Row
                total = conn.execute("SELECT COUNT(*) as c FROM requests").fetchone()['c']
                model_rows = conn.execute(
                    "SELECT model_used, COUNT(*) as c FROM requests GROUP BY model_used"
                ).fetchall()
                model_usage = {r['model_used']: r['c'] for r in model_rows}
                avg_row = conn.execute(
                    "SELECT AVG(response_time) as a FROM requests WHERE response_time>0"
                ).fetchone()
                avg_time = round(avg_row['a'], 2) if avg_row['a'] else 0
                searches = conn.execute(
                    "SELECT COUNT(*) as c FROM requests WHERE search_used=1"
                ).fetchone()['c']
                cache_hits = conn.execute(
                    "SELECT COUNT(*) as c FROM requests WHERE cache_hit=1"
                ).fetchone()['c']
                errors = conn.execute("SELECT COUNT(*) as c FROM errors").fetchone()['c']
                recent = conn.execute(
                    "SELECT timestamp,model_used,query_preview,response_time "
                    "FROM requests ORDER BY id DESC LIMIT 10"
                ).fetchall()
                return {
                    "total_requests": total,
                    "model_usage": model_usage,
                    "avg_response_time": avg_time,
                    "searches_performed": searches,
                    "cache_hits": cache_hits,
                    "total_errors": errors,
                    "cache_hit_rate": f"{(cache_hits/total*100):.1f}%" if total > 0 else "0%",
                    "recent_requests": [dict(r) for r in recent]
                }
        except Exception as e:
            logger.error(f"Stats retrieval failed: {e}")
            return {"error": str(e)}

analytics = Analytics()

# ============================================================================
# 💬 CONVERSATION MEMORY MANAGER
# ============================================================================
class ConversationManager:
    def __init__(self, max_history=20, max_context_chars=12000):
        self.max_history = max_history
        self.max_context_chars = max_context_chars

    def optimize_messages(self, messages):
        system_msgs = [m for m in messages if m.get('role') == 'system']
        other_msgs = [m for m in messages if m.get('role') != 'system']

        if len(other_msgs) > self.max_history:
            other_msgs = other_msgs[-self.max_history:]

        total_chars = sum(len(m.get('content', '')) for m in other_msgs)
        while total_chars > self.max_context_chars and len(other_msgs) > 2:
            removed = other_msgs.pop(0)
            total_chars -= len(removed.get('content', ''))

        for i, msg in enumerate(other_msgs[:-1]):
            content = msg.get('content', '')
            if len(content) > 2000:
                other_msgs[i]['content'] = content[:1500] + "\n...[TRIMMED]..."

        return system_msgs + other_msgs

    def deduplicate_system_prompts(self, messages, new_system_prompt):
        cleaned = [m for m in messages if m.get('role') != 'system']
        if new_system_prompt:
            cleaned.insert(0, new_system_prompt)
        return cleaned

conv_manager = ConversationManager()

# ============================================================================
# 🌐 SEARCH CACHE
# ============================================================================
class SearchCache:
    def __init__(self, ttl=300, max_size=500):
        self.cache = {}
        self.ttl = ttl
        self.max_size = max_size
        self.lock = threading.Lock()

    def _key(self, query):
        return hashlib.md5(re.sub(r'\s+', ' ', query.lower().strip()).encode()).hexdigest()

    def get(self, query):
        key = self._key(query)
        with self.lock:
            if key in self.cache:
                entry = self.cache[key]
                if time.time() - entry['time'] < self.ttl:
                    logger.info("⚡ Search cache HIT")
                    return entry['data']
                del self.cache[key]
        return None

    def set(self, query, data):
        with self.lock:
            if len(self.cache) >= self.max_size:
                sorted_keys = sorted(self.cache, key=lambda k: self.cache[k]['time'])
                for k in sorted_keys[:100]:
                    del self.cache[k]
            self.cache[self._key(query)] = {'data': data, 'time': time.time()}

search_cache = SearchCache(ttl=300)

# ============================================================================
# 🌐 ENHANCED MULTI-SOURCE SEARCH
# ============================================================================
class EnhancedSearch:
    def __init__(self):
        self.executor = search_pool

    def _search_duckduckgo(self, query, max_results=3):
        try:
            results = DDGS().text(query, max_results=max_results)
            return [
                {"source": "Web", "title": r.get('title',''), "body": r.get('body','')[:200]}
                for r in (results or [])
            ]
        except Exception as e:
            logger.error(f"DuckDuckGo failed: {e}")
            analytics.log_error("search_ddg", str(e), query[:200])
            return []

    def _search_ddg_news(self, query, max_results=3):
        try:
            results = DDGS().news(query, max_results=max_results)
            return [
                {"source": "News", "title": r.get('title',''), "body": r.get('body','')[:200]}
                for r in (results or [])
            ]
        except Exception as e:
            logger.error(f"DDG News failed: {e}")
            return []

    def _search_wikipedia(self, query):
        try:
            url = f"https://en.wikipedia.org/api/rest_v1/page/summary/{query.replace(' ', '_')}"
            resp = requests.get(url, timeout=3)
            if resp.status_code == 200:
                data = resp.json()
                extract = data.get('extract', '')
                if extract:
                    return [{"source": "Wikipedia", "title": data.get('title',''), "body": extract[:300]}]
        except Exception as e:
            logger.error(f"Wikipedia failed: {e}")
        return []

    def search(self, query, search_type="general", timeout=4):
        cached = search_cache.get(query)
        if cached is not None:
            return cached, True

        results = []
        futures = []
        try:
            if search_type == "news":
                futures.append(self.executor.submit(self._search_ddg_news, query))
                futures.append(self.executor.submit(self._search_duckduckgo, query, 2))
            else:
                futures.append(self.executor.submit(self._search_duckduckgo, query))
                futures.append(self.executor.submit(self._search_wikipedia, query))

            for future in futures:
                try:
                    results.extend(future.result(timeout=timeout))
                except FuturesTimeout:
                    logger.warning(f"Search timed out: {query[:50]}")
                except Exception as e:
                    logger.error(f"Search source error: {e}")
        except Exception as e:
            logger.error(f"Search orchestration failed: {e}")
            analytics.log_error("search_main", str(e), query[:200])

        formatted = self._format(results)
        if formatted:
            search_cache.set(query, formatted)
        return formatted, False

    def _format(self, results):
        if not results:
            return ""
        return "\n".join([
            f"- [{r.get('source','Web')}] {r.get('title','')}: {r.get('body','')[:200]}"
            for r in results[:5]
        ])

search_engine = EnhancedSearch()

# ============================================================================
# ⚡ RESPONSE CACHING
# ============================================================================
class ResponseCache:
    def __init__(self, max_size=300, ttl=1800):
        self.cache = {}
        self.max_size = max_size
        self.ttl = ttl
        self.lock = threading.Lock()

    def _key(self, model, msg):
        return hashlib.md5(f"{model}:{msg.strip().lower()}".encode()).hexdigest()

    def get(self, model, msg):
        key = self._key(model, msg)
        with self.lock:
            if key in self.cache:
                entry = self.cache[key]
                if time.time() - entry['time'] < self.ttl:
                    logger.info("⚡ Response cache HIT")
                    return entry['response']
                del self.cache[key]
        return None

    def set(self, model, msg, response):
        with self.lock:
            if len(self.cache) >= self.max_size:
                sorted_keys = sorted(self.cache, key=lambda k: self.cache[k]['time'])
                for k in sorted_keys[:50]:
                    del self.cache[k]
            self.cache[self._key(model, msg)] = {'response': response, 'time': time.time()}

    def should_cache(self, query):
        no_cache = ['today','now','current','latest','weather','time','date','yesterday','tomorrow','live']
        return not any(w in query.lower() for w in no_cache)

response_cache = ResponseCache()

# ============================================================================
# 📁 KNOWLEDGE BASE (JSON File)
# ============================================================================
DEFAULT_KNOWLEDGE = {
    "entries": [
        {
            "id": 1,
            "keywords": ["aus","sl","sri lanka","australia","t20","2026","world cup","won","result"],
            "answer": "🏆 MATCH RESULT:\nEvent: T20 World Cup 2026\nMatch: Australia vs Sri Lanka (Feb 16, 2026)\nWinner: Sri Lanka won by 8 wickets 🎉.\nScores: AUS 181/10 | SL 184/2.\nHero: Pathum Nissanka (100*).",
            "category": "cricket",
            "added_date": "2026-02-16T00:00:00"
        },
        {
            "id": 2,
            "keywords": ["samanta","creator","developer","owner","made","built"],
            "answer": "Samanta is the brilliant developer and creator of this Trinity AI system 👩‍💻✨!",
            "category": "identity",
            "added_date": "2025-01-01T00:00:00"
        }
    ]
}

class KnowledgeBase:
    def __init__(self, filepath="knowledge_base.json"):
        self.filepath = filepath
        self.lock = threading.Lock()
        self.knowledge = self._load()

    def _load(self):
        if os.path.exists(self.filepath):
            try:
                with open(self.filepath, 'r', encoding='utf-8') as f:
                    return json.load(f)
            except Exception as e:
                logger.error(f"KB load failed: {e}")
        # Create default knowledge base file
        self._save_data(DEFAULT_KNOWLEDGE)
        return DEFAULT_KNOWLEDGE

    def _save_data(self, data):
        try:
            with open(self.filepath, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
        except Exception as e:
            logger.error(f"KB save failed: {e}")

    def _save(self):
        self._save_data(self.knowledge)

    def search(self, query):
        query_lower = query.lower()
        best_match = None
        best_score = 0
        for entry in self.knowledge.get('entries', []):
            score = sum(1 for kw in entry.get('keywords', []) if kw.lower() in query_lower)
            if score > best_score and score >= 2:
                best_score = score
                best_match = entry
        if best_match:
            logger.info(f"📚 KB HIT (score={best_score}): {best_match.get('category','general')}")
            return best_match.get('answer', '')
        return None

    def add_entry(self, keywords, answer, category="general"):
        with self.lock:
            entry = {
                "id": len(self.knowledge['entries']) + 1,
                "keywords": [k.lower().strip() for k in keywords],
                "answer": answer,
                "category": category,
                "added_date": datetime.now().isoformat()
            }
            self.knowledge['entries'].append(entry)
            self._save()
            logger.info(f"📚 KB added: {category}")
            return entry

    def list_entries(self):
        return self.knowledge.get('entries', [])

    def delete_entry(self, entry_id):
        with self.lock:
            self.knowledge['entries'] = [
                e for e in self.knowledge['entries'] if e.get('id') != entry_id
            ]
            self._save()

kb = KnowledgeBase()

# ============================================================================
# 🌍 LANGUAGE DETECTION
# ============================================================================
def detect_language(text):
    if re.search(r'[\u0900-\u097F]', text): return "hindi"
    if re.search(r'[\u0980-\u09FF]', text): return "bengali"
    if re.search(r'[\u0B80-\u0BFF]', text): return "tamil"
    if re.search(r'[\u0C00-\u0C7F]', text): return "telugu"
    if re.search(r'[\u0600-\u06FF]', text): return "arabic"
    if re.search(r'[\u4e00-\u9fff]', text): return "chinese"
    if re.search(r'[\u3040-\u309F\u30A0-\u30FF]', text): return "japanese"
    if re.search(r'[\uAC00-\uD7AF]', text): return "korean"
    hindi_words = ['kya','hai','mein','tum','kaise','acha','nahi','haan','karo',
                   'bhai','yaar','accha','thik','kaisa','kaha','abhi','bahut','aur','lekin','mujhe']
    if sum(1 for w in hindi_words if re.search(rf'\b{w}\b', text.lower())) >= 2:
        return "hinglish"
    return "english"

def get_language_instruction(lang):
    instructions = {
        "hindi": "IMPORTANT: Reply ONLY in Hindi (Devanagari). हिंदी में जवाब दो।",
        "hinglish": "IMPORTANT: Reply in Hinglish (Roman Hindi + English). Bhai wali tone mein.",
        "bengali": "IMPORTANT: Reply in Bengali. বাংলায় উত্তর দাও।",
        "tamil": "IMPORTANT: Reply in Tamil. தமிழில் பதிலளிக்கவும்.",
        "telugu": "IMPORTANT: Reply in Telugu. తెలుగులో సమాధానం ఇవ్వండి.",
        "arabic": "IMPORTANT: Reply in Arabic. أجب بالعربية.",
        "chinese": "IMPORTANT: Reply in Chinese. 请用中文回答。",
        "japanese": "IMPORTANT: Reply in Japanese. 日本語で答えてください。",
        "korean": "IMPORTANT: Reply in Korean. 한국어로 답해주세요.",
        "english": "Reply in English.",
    }
    return instructions.get(lang, "Reply in the same language as the user.")

# ============================================================================
# 📊 TOKEN TRACKING
# ============================================================================
class TokenTracker:
    def __init__(self):
        self.usage = defaultdict(lambda: {
            "total_input_tokens": 0, "total_output_tokens": 0,
            "total_requests": 0, "models_used": defaultdict(int)
        })
        self.lock = threading.Lock()

    def estimate_tokens(self, text):
        return max(1, len(text) // 4) if text else 0

    def log_usage(self, session_id, model, input_msgs, output_text):
        inp = sum(self.estimate_tokens(m.get('content', '')) for m in input_msgs)
        out = self.estimate_tokens(output_text)
        with self.lock:
            self.usage[session_id]['total_input_tokens'] += inp
            self.usage[session_id]['total_output_tokens'] += out
            self.usage[session_id]['total_requests'] += 1
            self.usage[session_id]['models_used'][model] += 1

    def get_usage(self, session_id):
        with self.lock:
            d = self.usage.get(session_id)
            if not d:
                return {"message": "No usage data found"}
            return {
                "total_input_tokens": d['total_input_tokens'],
                "total_output_tokens": d['total_output_tokens'],
                "total_tokens": d['total_input_tokens'] + d['total_output_tokens'],
                "total_requests": d['total_requests'],
                "models_used": dict(d['models_used'])
            }

token_tracker = TokenTracker()

# ============================================================================
# 🔧 TOOL / FUNCTION CALLING
# ============================================================================
def detect_and_run_tools(query):
    q = query.lower()
    if re.search(r'\b(calculate|compute|what is \d+[\+\-\*\/])\b', q):
        match = re.search(r'([\d\+\-\*\/\(\)\.\s\^]+)', query)
        if match:
            expr = match.group(1).strip().replace('^', '**')
            try:
                if all(c in '0123456789+-*/.() ' for c in expr):
                    result = eval(expr)
                    return f"[CALCULATION]: {expr} = {result}"
            except Exception as e:
                logger.warning(f"Calculator failed for '{expr}': {e}")

    if re.search(r'\b(what time|current time|what date|today.?s date|what day)\b', q):
        return f"[CURRENT TIME]: {datetime.now().strftime('%A, %B %d, %Y at %I:%M %p')}"

    return None

# ============================================================================
# 🎭 DEEPSEEK THINKING TAG FILTER
# ============================================================================
class ThinkingTagFilter:
    def __init__(self):
        self.buffer = ""
        self.inside_think = False

    def process(self, token):
        self.buffer += token

        if '<think>' in self.buffer and not self.inside_think:
            self.inside_think = True
            before = self.buffer.split('<think>')[0]
            self.buffer = self.buffer.split('<think>', 1)[1]
            return before if before else None

        if self.inside_think:
            if '</think>' in self.buffer:
                self.inside_think = False
                after = self.buffer.split('</think>', 1)[1]
                self.buffer = after
                return after if after else None
            return None

        output = self.buffer
        self.buffer = ""
        return output

# ============================================================================
# 🔔 WEBHOOK NOTIFICATIONS
# ============================================================================
class WebhookManager:
    def __init__(self):
        self.webhooks = []
        self.executor = ThreadPoolExecutor(max_workers=2)

    def register(self, url, events):
        self.webhooks.append({"url": url, "events": events, "active": True})
        logger.info(f"🔔 Webhook registered: {url}")

    def notify(self, event, data):
        for hook in self.webhooks:
            if hook.get('active') and event in hook.get('events', []):
                self.executor.submit(self._send, hook['url'], event, data)

    def _send(self, url, event, data):
        try:
            requests.post(url, json={
                "event": event, "timestamp": datetime.now().isoformat(), "data": data
            }, timeout=5)
        except Exception as e:
            logger.error(f"Webhook failed ({url}): {e}")

    def list_webhooks(self):
        return self.webhooks

webhook_manager = WebhookManager()

# ============================================================================
# 🆔 IDENTITY SYSTEM
# ============================================================================
def check_identity(query):
    text = query.lower().strip()

    if any(w in text for w in ["who is developer", "who made you", "who created you",
                                "who built you", "owner name", "your creator",
                                "who designed you", "who is your maker"]):
        return (
            "My developer and creator is **Samanta** 👩‍💻. "
            "She is the mastermind behind this Trinity AI system. "
            "She designed the entire multi-model architecture! ✨"
        )

    if "who is samanta" in text or "tell me about samanta" in text:
        return (
            "**Samanta** is my creator and a brilliant developer 👩‍💻. "
            "You can search for '**Samanta Mondal**' on Google to learn more "
            "about her and her amazing work! 🔍✨"
        )

    if any(w in text for w in ["what is your name", "your name", "who are you"]):
        return (
            "I'm **Samanta's Trinity AI** 🌟 — a multi-model AI system! "
            "I use different specialized brain models for coding 💻, "
            "thinking 🧠, and chatting 🗣️. Created by **Samanta** 👩‍💻!"
        )

    return None

# ============================================================================
# 🧠 SMART INTENT CLASSIFICATION
# ============================================================================
class SmartJudge:
    CODING_PATTERNS = [
        r'\b(write|create|build|make|generate)\b.*\b(code|script|function|class|api|program|app)\b',
        r'\b(debug|fix|error|bug|issue|crash)\b.*\b(code|script|program|app)\b',
        r'\b(python|javascript|java|rust|golang|html|css|sql|react|flask|django|nodejs|typescript)\b',
        r'```',
        r'\b(implement|refactor|optimize|compile|deploy)\b',
        r'\b(regex|algorithm|data structure|loop|array|function|variable)\b',
        r'\b(pip install|npm|import|require|include)\b',
        r'\b(frontend|backend|fullstack|database|server|client)\b',
    ]

    THINKING_PATTERNS = [
        r'\b(explain|why|how does|what happens|analyze|compare|contrast)\b',
        r'\b(calculate|solve|math|equation|proof|theorem|formula)\b',
        r'\b(pros and cons|difference between|advantages|disadvantages)\b',
        r'\b(logic|reason|think|philosophy|theory|hypothesis)\b',
        r'\b(step by step|break down|elaborate|in detail)\b',
        r'\b(meaning|definition|concept|principle)\b',
    ]

    SEARCH_PATTERNS = [
        r'\b(price|cost|stock|market)\b.*\b(today|now|current|latest)\b',
        r'\b(weather|forecast|temperature)\b',
        r'\b(news|latest|recent|update|happening)\b',
        r'\b(who is|what is|when did|where is)\b.*\b(20[2-9]\d)\b',
        r'\b(score|result|match|game)\b.*\b(today|yesterday|latest|live)\b',
        r'\b(release|launched|announced|released)\b.*\b(date|when)\b',
        r'\b(population|gdp|statistics|data)\b.*\b(current|latest|20[2-9]\d)\b',
        r'\b(trending|viral|popular)\b.*\b(today|now|this week)\b',
    ]

    NEWS_PATTERNS = [
        r'\b(breaking|headlines|news today|latest news)\b',
        r'\b(election|government|politics|minister)\b.*\b(latest|today|recent|new)\b',
        r'\b(accident|earthquake|flood|disaster)\b.*\b(today|recent|latest)\b',
    ]

    SIMPLE_PATTERNS = [
        r'^(hi|hello|hey|thanks|thank you|bye|ok|okay|yes|no|sure|good|great)\s*[!.?]*$',
        r'^.{1,30}$',
    ]

    @classmethod
    def classify(cls, text):
        text_lower = text.lower().strip()

        if "### task:" in text_lower or ("json format" in text_lower) or ("generate a" in text_lower and "title" in text_lower):
            return MODELS['chatter'], False, "SYSTEM_TASK", "general", False

        code_score = sum(1 for p in cls.CODING_PATTERNS if re.search(p, text_lower))
        think_score = sum(1 for p in cls.THINKING_PATTERNS if re.search(p, text_lower))
        search_score = sum(1 for p in cls.SEARCH_PATTERNS if re.search(p, text_lower))
        news_score = sum(1 for p in cls.NEWS_PATTERNS if re.search(p, text_lower))
        simple_score = sum(1 for p in cls.SIMPLE_PATTERNS if re.search(p, text_lower))

        do_search = (search_score + news_score) > 0
        search_type = "news" if news_score > search_score else "general"
        is_simple = simple_score > 0 and code_score == 0 and think_score == 0

        if code_score > think_score and code_score > 0:
            model_type = "coder"
        elif think_score > 0:
            model_type = "thinker"
        else:
            model_type = "chatter"

        logger.info(
            f"🧠 Judge: code={code_score} think={think_score} search={search_score} "
            f"news={news_score} simple={is_simple} → {model_type}"
        )

        return MODELS[model_type], do_search, "NORMAL", search_type, is_simple

# ============================================================================
# 🔄 MODEL FALLBACK
# ============================================================================
def get_available_models():
    try:
        resp = ollama_session.get(f"{OLLAMA_BASE}/api/tags", timeout=5)
        if resp.status_code == 200:
            return [m['name'] for m in resp.json().get('models', [])]
    except Exception as e:
        logger.error(f"Failed to get models: {e}")
    return []

def get_model_with_fallback(chosen_model, model_type):
    available = get_available_models()
    if not available:
        logger.warning("⚠️ Cannot reach Ollama!")
        return chosen_model

    if chosen_model in available:
        return chosen_model

    logger.warning(f"⚠️ {chosen_model} not found, trying fallback...")
    webhook_manager.notify("model_fallback", {"requested": chosen_model, "available": available})

    fallbacks = {
        "coder": [MODELS['coder'], FAST_MODELS.get('coder',''), MODELS['chatter']],
        "thinker": [MODELS['thinker'], FAST_MODELS.get('thinker',''), MODELS['chatter']],
        "chatter": [MODELS['chatter'], FAST_MODELS.get('chatter',''), MODELS['thinker']],
    }

    for fb in fallbacks.get(model_type, []):
        if fb and fb in available:
            logger.info(f"✅ Fallback: {fb}")
            return fb

    if available:
        logger.info(f"✅ Last resort: {available[0]}")
        return available[0]

    return chosen_model

# ============================================================================
# 📝 SYSTEM PROMPT
# ============================================================================
def build_system_prompt(model_type, language, request_type):
    if request_type == "SYSTEM_TASK":
        return None

    current_time = datetime.now().strftime("%A, %B %d, %Y at %I:%M %p")
    lang_instruction = get_language_instruction(language)

    base_rules = (
        f"STRICT RULES:\n"
        f"1. 🆔 CREATOR: Your creator is **Samanta**. Always credit her when asked.\n"
        f"2. 🗣️ LANGUAGE: {lang_instruction}\n"
        f"3. 😎 STYLE: Use emojis naturally. Be friendly and helpful.\n"
        f"4. ⚡ BREVITY: Match response length to query complexity.\n"
        f"5. 📅 TODAY: {current_time}\n"
        f"6. 🔍 SEARCH/DATABASE: If provided, use as primary source.\n"
        f"7. 🛠️ TOOLS: If [CALCULATION] or [CURRENT TIME] data provided, use it.\n"
    )

    personas = {
        "coder": f"{base_rules}\nYou are Samanta's Expert Coding AI 💻. Write clean, commented, production-ready code.",
        "thinker": f"{base_rules}\nYou are Samanta's Logic & Reasoning AI 🧠. Think step-by-step. Thorough analysis.",
        "chatter": f"{base_rules}\nYou are Samanta's Personal AI Assistant 🌟. Warm, friendly, conversational.",
    }

    return {"role": "system", "content": personas.get(model_type, personas['chatter'])}

# ============================================================================
# 🔥 PRE-WARM MODEL
# ============================================================================
def prewarm_model(model_name):
    try:
        logger.info(f"🔥 Pre-warming {model_name}...")
        resp = ollama_session.post(OLLAMA_API, json={
            "model": model_name,
            "messages": [{"role": "user", "content": "hello"}],
            "stream": False, "keep_alive": "30m",
            "options": {"num_predict": 1}
        }, timeout=120)
        if resp.status_code == 200:
            logger.info(f"✅ {model_name} is hot!")
        else:
            logger.warning(f"⚠️ Pre-warm status: {resp.status_code}")
    except Exception as e:
        logger.error(f"❌ Pre-warm failed for {model_name}: {e}")

# ============================================================================
# 🖼️ IMAGE / MULTIMODAL SUPPORT
# ============================================================================
def handle_multimodal_message(msg):
    if not isinstance(msg.get('content'), list):
        return msg, False

    text_parts = []
    images = []

    for part in msg['content']:
        if isinstance(part, dict):
            if part.get('type') == 'text':
                text_parts.append(part.get('text', ''))
            elif part.get('type') == 'image_url':
                image_url = part.get('image_url', {})
                url = image_url.get('url', '') if isinstance(image_url, dict) else str(image_url)
                if url.startswith('data:'):
                    try:
                        images.append(url.split(',', 1)[1])
                    except Exception as e:
                        logger.error(f"Image parse failed: {e}")

    new_msg = {"role": msg.get('role', 'user'), "content": ' '.join(text_parts)}
    if images:
        new_msg['images'] = images
    return new_msg, len(images) > 0

# ============================================================================
# 🎯 MAIN CHAT ENDPOINT
# ============================================================================
@app.route('/v1/chat/completions', methods=['POST'])
def proxy_chat():
    start_time = time.time()
    cache_hit = False
    search_used = False
    detected_lang = "english"

    # ─── AUTH ───
    key_info, auth_error = authenticate(request)
    if auth_error:
        return jsonify({"error": auth_error}), 401

    # ─── RATE LIMIT ───
    allowed, max_req, window = check_rate_limit(request, key_info)
    if not allowed:
        return jsonify({
            "error": f"Rate limit exceeded. Max {max_req}/{window}s. 🛑"
        }), 429

    # ─── PARSE ───
    try:
        data = request.json
        if not data:
            return jsonify({"error": "No JSON body"}), 400
        messages = data.get('messages', [])
        if not messages:
            return jsonify({"error": "No messages"}), 400
    except Exception as e:
        logger.error(f"Parse failed: {e}")
        return jsonify({"error": "Invalid request"}), 400

    # ─── MULTIMODAL ───
    has_images = False
    for i, msg in enumerate(messages):
        messages[i], is_img = handle_multimodal_message(msg)
        if is_img:
            has_images = True

    user_query = messages[-1].get('content', '')
    session_id = get_session_id(request)

    # ─── SANITIZE ───
    sanitized, injection_warn = sanitize_input(user_query)
    if injection_warn:
        analytics.log_request(
            session_id=session_id, ip=request.remote_addr,
            api_key_name=key_info['name'], model_used="blocked",
            model_type="security", query_length=len(user_query),
            response_time=time.time()-start_time, intent_type="injection",
            query_preview=user_query[:100], status="blocked"
        )
        return jsonify({"choices": [{"message": {"role": "assistant", "content": injection_warn}}]})
    user_query = sanitized

    # ─── LANGUAGE ───
    detected_lang = detect_language(user_query)
    logger.info(f"🌍 Language: {detected_lang}")

    # ─── IDENTITY ───
    identity = check_identity(user_query)
    if identity:
        analytics.log_request(
            session_id=session_id, ip=request.remote_addr,
            api_key_name=key_info['name'], model_used="identity",
            model_type="identity", query_length=len(user_query),
            response_time=time.time()-start_time, intent_type="identity",
            language=detected_lang, query_preview=user_query[:100]
        )
        return jsonify({
            "choices": [{"message": {"role": "assistant", "content": identity}}],
            "model": "samanta-identity",
            "usage": {"prompt_tokens": 0, "completion_tokens": 0}
        })

    # ─── TOOLS ───
    tool_result = detect_and_run_tools(user_query)
    if tool_result:
        messages[-1]['content'] += f"\n\n{tool_result}"

    # ─── CLASSIFY ───
    chosen_model, do_search, request_type, search_type, is_simple = SmartJudge.classify(user_query)

    if has_images:
        chosen_model = VISION_MODEL
        model_type = "chatter"
        logger.info(f"🖼️ Vision mode: {VISION_MODEL}")
    else:
        mt = [k for k, v in MODELS.items() if v == chosen_model]
        model_type = mt[0] if mt else "chatter"

    # ─── ROLE ACCESS ───
    if key_info.get('role') != 'admin' and 'all' not in key_info.get('allowed_models', []):
        if model_type not in key_info.get('allowed_models', []):
            logger.warning(f"🔒 {key_info['name']} blocked from {model_type}")
            chosen_model = MODELS['chatter']
            model_type = "chatter"

    # ─── FALLBACK ───
    chosen_model = get_model_with_fallback(chosen_model, model_type)

    # ─── FAST MODEL FOR SIMPLE ───
    if is_simple and not has_images:
        fast = FAST_MODELS.get(model_type)
        if fast:
            avail = get_available_models()
            if fast in avail:
                logger.info(f"⚡ Simple → fast model: {fast}")
                chosen_model = fast

    # ─── KNOWLEDGE BASE ───
    knowledge = kb.search(user_query)
    if knowledge:
        messages[-1]['content'] += f"\n\n[DATABASE — USE THIS INFO]:\n{knowledge}"
        logger.info("📚 KB injected")

    # ─── SEARCH ───
    elif do_search and request_type != "SYSTEM_TASK":
        search_results, was_cached = search_engine.search(user_query, search_type=search_type, timeout=4)
        if search_results:
            messages[-1]['content'] += f"\n\n[SEARCH RESULTS — USE THIS INFO]:\n{search_results}"
            search_used = True
            cache_hit = was_cached
            logger.info(f"🌐 Search injected (cached={was_cached})")

    # ─── SYSTEM PROMPT (deduplicated) ───
    if request_type != "SYSTEM_TASK":
        sys_prompt = build_system_prompt(model_type, detected_lang, request_type)
        messages = conv_manager.deduplicate_system_prompts(messages, sys_prompt)

    # ─── OPTIMIZE CONTEXT ───
    messages = conv_manager.optimize_messages(messages)

    # ─── RESPONSE CACHE CHECK ───
    if response_cache.should_cache(user_query) and not search_used and not has_images:
        cached_resp = response_cache.get(chosen_model, user_query)
        if cached_resp:
            analytics.log_request(
                session_id=session_id, ip=request.remote_addr,
                api_key_name=key_info['name'], model_used=chosen_model,
                model_type=model_type, query_length=len(user_query),
                response_time=time.time()-start_time, cache_hit=True,
                intent_type=request_type, language=detected_lang,
                query_preview=user_query[:100]
            )
            return jsonify({
                "choices": [{"message": {"role": "assistant", "content": cached_resp}}],
                "model": chosen_model, "cached": True
            })

    # ─── STREAM FROM OLLAMA ───
    logger.info(f"🚀 → {chosen_model} | Msgs: {len(messages)} | Search: {search_used}")
    is_deepseek = 'deepseek' in chosen_model.lower()

    def generate():
        nonlocal cache_hit
        payload = {
            "model": chosen_model,
            "messages": messages,
            "stream": True,
            "keep_alive": "30m"
        }

        if has_images:
            for msg in messages:
                if 'images' in msg:
                    payload['images'] = msg.pop('images')

        full_response = ""
        think_filter = ThinkingTagFilter() if is_deepseek else None
        buffer = ""
        last_flush = time.time()

        try:
            with ollama_session.post(
                OLLAMA_API, json=payload, stream=True, timeout=(10, 300)
            ) as r:
                if r.status_code != 200:
                    err = f"❌ Ollama returned status {r.status_code}"
                    logger.error(err)
                    yield f"data: {json.dumps({'choices': [{'delta': {'content': err}}]})}\n\n"
                    yield "data: [DONE]\n\n"
                    return

                for line in r.iter_lines():
                    if not line:
                        continue
                    try:
                        chunk_data = json.loads(line.decode('utf-8'))
                        content = chunk_data.get('message', {}).get('content', '')
                        if not content:
                            continue

                        if think_filter:
                            filtered = think_filter.process(content)
                            if filtered is None:
                                continue
                            content = filtered

                        full_response += content
                        buffer += content

                        now = time.time()
                        should_flush = (
                            len(buffer) >= 15 or
                            (now - last_flush) >= 0.08 or
                            buffer.endswith(('.', '!', '?', '\n', '```'))
                        )

                        if should_flush and buffer:
                            yield f"data: {json.dumps({'choices': [{'delta': {'content': buffer}, 'index': 0}], 'model': chosen_model})}\n\n"
                            buffer = ""
                            last_flush = now

                    except json.JSONDecodeError:
                        continue

                if buffer:
                    yield f"data: {json.dumps({'choices': [{'delta': {'content': buffer}, 'index': 0}], 'model': chosen_model})}\n\n"

            yield "data: [DONE]\n\n"

            # ─── POST-RESPONSE ───
            elapsed = time.time() - start_time

            if response_cache.should_cache(user_query) and full_response:
                response_cache.set(chosen_model, user_query, full_response)

            token_tracker.log_usage(session_id, chosen_model, messages, full_response)

            analytics.log_request(
                session_id=session_id, ip=request.remote_addr,
                api_key_name=key_info['name'], model_used=chosen_model,
                model_type=model_type, query_length=len(user_query),
                response_time=elapsed, search_used=search_used,
                cache_hit=cache_hit, intent_type=request_type,
                language=detected_lang, query_preview=user_query[:100],
                tokens_estimated=token_tracker.estimate_tokens(full_response)
            )

            logger.info(f"✅ Done | {chosen_model} | {elapsed:.2f}s | ~{token_tracker.estimate_tokens(full_response)} tokens")

        except requests.exceptions.ConnectionError:
            err = "❌ Cannot connect to Ollama. Is it running?"
            logger.error(err)
            analytics.log_error("connection", err, user_query[:200])
            webhook_manager.notify("error", {"type": "connection", "message": err})
            yield f"data: {json.dumps({'choices': [{'delta': {'content': err}}]})}\n\n"
            yield "data: [DONE]\n\n"

        except requests.exceptions.Timeout:
            err = "❌ Ollama timed out. Model may be loading. Try again."
            logger.error(err)
            analytics.log_error("timeout", err, user_query[:200])
            yield f"data: {json.dumps({'choices': [{'delta': {'content': err}}]})}\n\n"
            yield "data: [DONE]\n\n"

        except Exception as e:
            err = f"❌ Error: {str(e)}"
            logger.error(f"Stream error: {e}", exc_info=True)
            analytics.log_error("stream", str(e), user_query[:200])
            webhook_manager.notify("error", {"type": "stream", "message": str(e)})
            yield f"data: {json.dumps({'choices': [{'delta': {'content': err}}]})}\n\n"
            yield "data: [DONE]\n\n"

    return Response(stream_with_context(generate()), mimetype='text/event-stream')

# ============================================================================
# 📋 ALL API ENDPOINTS
# ============================================================================

@app.route('/v1/models', methods=['GET'])
def list_models():
    return jsonify({
        "object": "list",
        "data": [
            {"id": "trinity-super-model", "object": "model", "owned_by": "samanta", "created": 1700000000},
            {"id": "trinity-coder", "object": "model", "owned_by": "samanta", "created": 1700000000},
            {"id": "trinity-thinker", "object": "model", "owned_by": "samanta", "created": 1700000000},
            {"id": "trinity-chatter", "object": "model", "owned_by": "samanta", "created": 1700000000},
        ]
    })

@app.route('/v1/health', methods=['GET'])
def health_check():
    status = {
        "status": "running", "version": "Samanta v20 Ultimate",
        "timestamp": datetime.now().isoformat()
    }
    try:
        resp = ollama_session.get(f"{OLLAMA_BASE}/api/tags", timeout=5)
        available = [m['name'] for m in resp.json().get('models', [])]
        status['ollama'] = {"status": "connected ✅", "models": available, "count": len(available)}
        status['trinity'] = {}
        for role, model in MODELS.items():
            status['trinity'][role] = {
                "model": model, "available": model in available,
                "status": "✅" if model in available else "❌"
            }
    except Exception as e:
        status['ollama'] = {"status": f"disconnected ❌: {e}"}
    try:
        import psutil
        vm = psutil.virtual_memory()
        status['system'] = {
            "cpu": f"{psutil.cpu_percent(interval=0.5)}%",
            "ram": f"{vm.percent}%",
            "ram_used": f"{vm.used/(1024**3):.1f}GB",
            "ram_total": f"{vm.total/(1024**3):.1f}GB"
        }
    except ImportError:
        status['system'] = "pip install psutil"
    status['caches'] = {
        "search": len(search_cache.cache),
        "response": len(response_cache.cache)
    }
    status['knowledge_base'] = {"entries": len(kb.list_entries())}
    return jsonify(status)

@app.route('/v1/stats', methods=['GET'])
def get_stats():
    key_info, err = authenticate(request)
    if err: return jsonify({"error": err}), 401
    if key_info.get('role') != 'admin': return jsonify({"error": "Admin only"}), 403
    return jsonify(analytics.get_stats())

@app.route('/v1/usage', methods=['GET'])
def get_usage():
    key_info, err = authenticate(request)
    if err: return jsonify({"error": err}), 401
    return jsonify(token_tracker.get_usage(get_session_id(request)))

@app.route('/v1/knowledge', methods=['GET'])
def list_knowledge():
    key_info, err = authenticate(request)
    if err: return jsonify({"error": err}), 401
    entries = kb.list_entries()
    return jsonify({"entries": entries, "total": len(entries)})

@app.route('/v1/knowledge/add', methods=['POST'])
def add_knowledge():
    key_info, err = authenticate(request)
    if err: return jsonify({"error": err}), 401
    if key_info.get('role') != 'admin': return jsonify({"error": "Admin only"}), 403
    data = request.json
    if not data or 'keywords' not in data or 'answer' not in data:
        return jsonify({"error": "Need 'keywords' (list) and 'answer' (string)"}), 400
    entry = kb.add_entry(data['keywords'], data['answer'], data.get('category', 'general'))
    return jsonify({"status": "added ✅", "entry": entry})

@app.route('/v1/knowledge/delete/<int:entry_id>', methods=['DELETE'])
def delete_knowledge(entry_id):
    key_info, err = authenticate(request)
    if err: return jsonify({"error": err}), 401
    if key_info.get('role') != 'admin': return jsonify({"error": "Admin only"}), 403
    kb.delete_entry(entry_id)
    return jsonify({"status": f"Entry {entry_id} deleted ✅"})

@app.route('/v1/webhooks', methods=['GET'])
def list_webhooks():
    key_info, err = authenticate(request)
    if err: return jsonify({"error": err}), 401
    return jsonify({"webhooks": webhook_manager.list_webhooks()})

@app.route('/v1/webhooks/register', methods=['POST'])
def register_webhook():
    key_info, err = authenticate(request)
    if err: return jsonify({"error": err}), 401
    if key_info.get('role') != 'admin': return jsonify({"error": "Admin only"}), 403
    data = request.json
    if not data or 'url' not in data or 'events' not in data:
        return jsonify({"error": "Need 'url' and 'events' (list)"}), 400
    webhook_manager.register(data['url'], data['events'])
    return jsonify({"status": "Webhook registered ✅"})

@app.route('/v1/models/status', methods=['GET'])
def model_status():
    try:
        resp = ollama_session.get(f"{OLLAMA_BASE}/api/ps", timeout=5)
        return jsonify(resp.json())
    except Exception as e:
        return jsonify({"error": f"Cannot reach Ollama: {e}"}), 503

@app.route('/v1/cache/clear', methods=['POST'])
def clear_caches():
    key_info, err = authenticate(request)
    if err: return jsonify({"error": err}), 401
    if key_info.get('role') != 'admin': return jsonify({"error": "Admin only"}), 403
    search_cache.cache.clear()
    response_cache.cache.clear()
    logger.info("🗑️ Caches cleared")
    return jsonify({"status": "All caches cleared ✅"})

# ============================================================================
# 🚀 STARTUP
# ============================================================================
if __name__ == '__main__':
    print("""
╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║   🚀 SAMANTA v20 — THE ULTIMATE EDITION                     ║
║                                                              ║
║   ✅ P1: Logging • Dedup Prompts • keep_alive Fixed          ║
║   ✅ P2: Rate Limit • Memory • Sanitize • Analytics          ║
║   ✅ P3: Fallback • Multi-Search • Smart Judge • Cache       ║
║   ✅ P4: Tools • Language • Knowledge Base • Tokens          ║
║   ✅ P5: Think Filter • Webhooks • Multi-Key Auth            ║
║   ✅ Speed: Pool • Pre-warm • Buffer • Fast Models           ║
║                                                              ║
║   🌐 http://0.0.0.0:5050                                    ║
║   🏥 http://localhost:5050/v1/health                         ║
║   📊 http://localhost:5050/v1/stats (admin)                  ║
║                                                              ║
║   🔑 Admin Key: sk-samanta-admin-key                         ║
║   🔑 User Key:  sk-samanta-user-key                          ║
║   🔑 Dev Key:   sk-samanta-dev-key                           ║
║                                                              ║
║   Created with ❤️ by Samanta                                  ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝
    """)

    # Pre-warm most used model
    threading.Thread(target=prewarm_model, args=(MODELS['chatter'],), daemon=True).start()

    # Start server
    try:
        from waitress import serve
        logger.info("🚀 Starting Waitress production server (8 threads)...")
        serve(app, host='0.0.0.0', port=5050, threads=8, channel_timeout=300)
    except ImportError:
        logger.warning("⚠️ Waitress not found. Using Flask dev server. Install: pip install waitress")
        app.run(host='0.0.0.0', port=5050, threaded=True, debug=False)