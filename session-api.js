const crypto = require("node:crypto");

const SUPABASE_URL = () => String(process.env.SUPABASE_URL || "").replace(/\/+$/, "");
const SUPABASE_KEY = () => process.env.SUPABASE_SECRET_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY || "";
const SESSION_API_LIMIT = 120;
const SESSION_API_WINDOW = 60_000;
const sessionApiWindows = new Map();

function getEncryptionKey() {
    const value = String(process.env.SESSION_ENCRYPTION_KEY || "").trim();
    if (!/^[a-fA-F0-9]{64}$/.test(value)) {
        throw new Error("Central session encryption is not configured.");
    }
    return Buffer.from(value, "hex");
}

function decrypt(payload, context) {
    const parts = String(payload || "").split(".");
    if (parts.length !== 4 || parts[0] !== "v1") throw new Error("Invalid encrypted session record.");
    const decipher = crypto.createDecipheriv("aes-256-gcm", getEncryptionKey(), Buffer.from(parts[1], "base64"));
    decipher.setAAD(Buffer.from(context, "utf8"));
    decipher.setAuthTag(Buffer.from(parts[2], "base64"));
    return Buffer.concat([decipher.update(Buffer.from(parts[3], "base64")), decipher.final()]).toString("utf8");
}

function encrypt(value, context) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", getEncryptionKey(), iv);
    cipher.setAAD(Buffer.from(context, "utf8"));
    const encrypted = Buffer.concat([cipher.update(value, "utf8"), cipher.final()]);
    return ["v1", iv.toString("base64"), cipher.getAuthTag().toString("base64"), encrypted.toString("base64")].join(".");
}

function sessionRateLimit(req, res, next) {
    const now = Date.now();
    const ip = String(req.ip || req.socket?.remoteAddress || "unknown");
    let entry = sessionApiWindows.get(ip);
    if (!entry || now - entry.startedAt >= SESSION_API_WINDOW) {
        entry = { startedAt: now, count: 0 };
        sessionApiWindows.set(ip, entry);
    }
    if (entry.count >= SESSION_API_LIMIT) {
        res.setHeader("Retry-After", "60");
        return res.status(429).json({ status: false, error: "Session API rate limit reached." });
    }
    entry.count++;
    if (sessionApiWindows.size > 5000) {
        for (const [key, value] of sessionApiWindows) {
            if (now - value.startedAt >= SESSION_API_WINDOW) sessionApiWindows.delete(key);
        }
    }
    next();
}

const SUPABASE_RETRYABLE_STATUS = new Set([408, 425, 429, 500, 502, 503, 504]);
const SUPABASE_MAX_ATTEMPTS = 2;

function retryDelay(response, attempt) {
    const retryAfter = Number(response?.headers?.get("retry-after"));
    if (Number.isFinite(retryAfter) && retryAfter > 0) {
        return Math.min(retryAfter * 1000, 1000);
    }
    return Math.min(250 * (2 ** (attempt - 1)), 1000);
}

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

async function supabase(resource, options = {}) {
    const base = SUPABASE_URL();
    const key = SUPABASE_KEY();
    if (!base || !key) throw new Error("Central Supabase connection is not configured.");
    const headers = {
        apikey: key,
        Authorization: "Bearer " + key,
        Accept: "application/json",
        ...(options.headers || {})
    };
    if (options.body !== undefined) headers["Content-Type"] = "application/json";

    for (let attempt = 1; attempt <= SUPABASE_MAX_ATTEMPTS; attempt++) {
        let response;
        try {
            response = await fetch(base + "/rest/v1/" + resource, {
                method: options.method || "GET",
                headers,
                body: options.body === undefined ? undefined : JSON.stringify(options.body),
                signal: AbortSignal.timeout(15000)
            });
        } catch (error) {
            if (attempt >= SUPABASE_MAX_ATTEMPTS) throw error;
            console.warn("[SPIDER-API] Temporary Supabase network failure; retrying request:", {
                resource,
                attempt,
                maxAttempts: SUPABASE_MAX_ATTEMPTS
            });
            await sleep(retryDelay(null, attempt));
            continue;
        }

        if (!response.ok) {
            const detail = await response.text().catch(() => "");
            const error = new Error("Session database request failed (" + response.status + ").");
            error.statusCode = response.status;
            error.detail = detail.slice(0, 300);

            if (
                !SUPABASE_RETRYABLE_STATUS.has(response.status) ||
                attempt >= SUPABASE_MAX_ATTEMPTS
            ) {
                throw error;
            }

            console.warn("[SPIDER-API] Supabase returned a temporary HTTP status; retrying request:", {
                resource,
                status: response.status,
                attempt,
                maxAttempts: SUPABASE_MAX_ATTEMPTS
            });
            await sleep(retryDelay(response, attempt));
            continue;
        }

        const responseText = await response.text();
        const data = responseText ? JSON.parse(responseText) : null;
        return options.includeHeaders
            ? { data, headers: response.headers }
            : data;
    }

    throw new Error("Session database request could not be completed.");
}

async function authorizeSession(req, requireLease = false) {
    const token = String(req.get("authorization") || "").replace(/^Bearer\s+/i, "").trim();
    if (!/^Blix-xer:[a-fA-F0-9]{10}$/.test(token)) return null;
    const fields = requireLease
        ? "id,session_code,status,session_id_delivered,encrypted_creds,runtime_lease_owner,runtime_lease_expires_at"
        : "id,session_code,status,session_id_delivered,encrypted_creds";
    const query = new URLSearchParams({
        select: fields,
        session_code: "eq." + token,
        status: "eq.connected",
        session_id_delivered: "eq.true",
        limit: "2"
    });
    const rows = await supabase("whatsapp_sessions?" + query.toString());
    if (!Array.isArray(rows) || rows.length !== 1 || rows[0].session_code !== token) return null;
    if (requireLease) {
        const owner = String(req.get("x-spider-session-lease") || "").trim();
        const expiresAt = Date.parse(rows[0].runtime_lease_expires_at || "");
        if (
            !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(owner) ||
            rows[0].runtime_lease_owner !== owner ||
            !Number.isFinite(expiresAt) ||
            expiresAt <= Date.now()
        ) return null;
    }
    return rows[0];
}

function isSessionApiConfigured() {
    return Boolean(SUPABASE_URL() && SUPABASE_KEY() && /^[a-fA-F0-9]{64}$/.test(process.env.SESSION_ENCRYPTION_KEY || ""));
}

function registerSessionRoutes(app) {
    app.post("/api/session/lease/acquire", sessionRateLimit, async (req, res) => {
        res.set("Cache-Control", "no-store");
        try {
            const session = await authorizeSession(req);
            if (!session) return res.status(401).json({ status: false, error: "Session ID is invalid or inactive." });
            const owner = String(req.body?.owner || "").trim();
            if (!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(owner)) {
                return res.status(400).json({ status: false, error: "Invalid runtime lease owner." });
            }
            const now = new Date();
            const expiresAt = new Date(now.getTime() + 90_000).toISOString();
            const query = new URLSearchParams({
                id: "eq." + session.id,
                session_code: "eq." + session.session_code,
                status: "eq.connected",
                session_id_delivered: "eq.true",
                or: "(runtime_lease_owner.eq." + owner +
                    ",runtime_lease_owner.is.null,runtime_lease_expires_at.is.null,runtime_lease_expires_at.lt." +
                    now.toISOString() + ")"
            });
            const updated = await supabase("whatsapp_sessions?" + query.toString(), {
                method: "PATCH",
                body: { runtime_lease_owner: owner, runtime_lease_expires_at: expiresAt, updated_at: now.toISOString() },
                headers: { Prefer: "return=representation" }
            });
            if (!Array.isArray(updated) || updated.length !== 1) {
                return res.status(409).json({ status: false, error: "This WhatsApp session is already active on another SPIDER-MD instance." });
            }
            console.log("[SPIDER-API] Runtime lease acquired for an active WhatsApp session.");
            return res.json({ status: true, expiresAt });
        } catch (error) {
            console.error("[SPIDER-API] Runtime lease acquisition failed:", error.message);
            return res.status(502).json({ status: false, error: "Could not acquire the WhatsApp session runtime lease." });
        }
    });

    app.post("/api/session/lease/renew", sessionRateLimit, async (req, res) => {
        res.set("Cache-Control", "no-store");
        try {
            const session = await authorizeSession(req);
            if (!session) return res.status(401).json({ status: false, error: "Session ID is invalid or inactive." });
            const owner = String(req.body?.owner || "").trim();
            if (!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(owner)) {
                return res.status(400).json({ status: false, error: "Invalid runtime lease owner." });
            }
            const now = new Date();
            const expiresAt = new Date(now.getTime() + 90_000).toISOString();
            const query = new URLSearchParams({
                id: "eq." + session.id,
                session_code: "eq." + session.session_code,
                status: "eq.connected",
                session_id_delivered: "eq.true",
                runtime_lease_owner: "eq." + owner
            });
            const updated = await supabase("whatsapp_sessions?" + query.toString(), {
                method: "PATCH",
                body: { runtime_lease_expires_at: expiresAt, updated_at: now.toISOString() },
                headers: { Prefer: "return=representation" }
            });
            if (!Array.isArray(updated) || updated.length !== 1) {
                return res.status(409).json({ status: false, error: "This SPIDER-MD instance no longer owns the WhatsApp session lease." });
            }
            return res.json({ status: true, expiresAt });
        } catch (error) {
            console.error("[SPIDER-API] Runtime lease renewal failed:", error.message);
            return res.status(502).json({ status: false, error: "Could not renew the WhatsApp session runtime lease." });
        }
    });

    app.post("/api/session/lease/release", sessionRateLimit, async (req, res) => {
        res.set("Cache-Control", "no-store");
        try {
            const session = await authorizeSession(req);
            if (!session) return res.status(401).json({ status: false, error: "Session ID is invalid or inactive." });
            const owner = String(req.body?.owner || "").trim();
            if (!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(owner)) {
                return res.status(400).json({ status: false, error: "Invalid runtime lease owner." });
            }
            const query = new URLSearchParams({
                id: "eq." + session.id,
                session_code: "eq." + session.session_code,
                runtime_lease_owner: "eq." + owner
            });
            const updated = await supabase("whatsapp_sessions?" + query.toString(), {
                method: "PATCH",
                body: { runtime_lease_owner: null, runtime_lease_expires_at: null, updated_at: new Date().toISOString() },
                headers: { Prefer: "return=representation" }
            });
            return res.json({ status: true, released: Array.isArray(updated) && updated.length === 1 });
        } catch (error) {
            console.error("[SPIDER-API] Runtime lease release failed:", error.message);
            return res.status(502).json({ status: false, error: "Could not release the WhatsApp session runtime lease." });
        }
    });

    app.post("/api/session/restore", sessionRateLimit, async (req, res) => {
        res.set("Cache-Control", "no-store");
        const startedAt = Date.now();
        const requestId = crypto.randomUUID().slice(0, 8);
        console.log("[SPIDER-API] Session restore request received. Request:", requestId);
        try {
            console.log("[SPIDER-API] Session restore: checking authorization. Request:", requestId);
            const session = await authorizeSession(req, true);
            if (!session || !session.encrypted_creds) {
                console.warn("[SPIDER-API] Session restore rejected: no active delivered session. Request:", requestId);
                return res.status(401).json({ status: false, error: "Session ID is invalid, not connected, or not yet delivered." });
            }
            console.log("[SPIDER-API] Session restore authorized; decrypting credentials. Request:", requestId);
            const creds = JSON.parse(decrypt(session.encrypted_creds, session.id + ":creds"));
            const rows = [];
            const firstQuery = new URLSearchParams({
                select: "key_type,key_id,encrypted_value",
                session_id: "eq." + session.id,
                order: "key_type.asc,key_id.asc",
                limit: "1000",
                offset: "0"
            });
            console.log("[SPIDER-API] Session restore: loading first key page. Request:", requestId);
            const firstPage = await supabase("whatsapp_session_keys?" + firstQuery.toString(), {
                headers: { Prefer: "count=exact" },
                includeHeaders: true
            });
            if (!firstPage || !Array.isArray(firstPage.data)) throw new Error("Invalid session-key response.");
            const totalKeys = Number(String(firstPage.headers?.get("content-range") || "").split("/").pop());
            const appendPage = page => {
                for (const row of page) {
                    const value = JSON.parse(decrypt(row.encrypted_value, session.id + ":key:" + row.key_type + ":" + row.key_id));
                    rows.push({ type: row.key_type, id: row.key_id, value });
                }
            };
            appendPage(firstPage.data);
            if (Number.isSafeInteger(totalKeys) && totalKeys >= firstPage.data.length) {
                if (totalKeys > 100000) throw new Error("Session key limit exceeded.");
                const offsets = [];
                for (let offset = 1000; offset < totalKeys; offset += 1000) offsets.push(offset);
                const concurrency = 8;
                for (let index = 0; index < offsets.length; index += concurrency) {
                    const pages = await Promise.all(offsets.slice(index, index + concurrency).map(offset => {
                        const query = new URLSearchParams({
                            select: "key_type,key_id,encrypted_value",
                            session_id: "eq." + session.id,
                            order: "key_type.asc,key_id.asc",
                            limit: "1000",
                            offset: String(offset)
                        });
                        return supabase("whatsapp_session_keys?" + query.toString());
                    }));
                    for (const page of pages) {
                        if (!Array.isArray(page)) throw new Error("Invalid session-key response.");
                        appendPage(page);
                    }
                }
            } else {
                let offset = firstPage.data.length;
                while (firstPage.data.length === 1000 && offset <= 100000) {
                    const query = new URLSearchParams({
                        select: "key_type,key_id,encrypted_value",
                        session_id: "eq." + session.id,
                        order: "key_type.asc,key_id.asc",
                        limit: "1000",
                        offset: String(offset)
                    });
                    const page = await supabase("whatsapp_session_keys?" + query.toString());
                    if (!Array.isArray(page)) throw new Error("Invalid session-key response.");
                    appendPage(page);
                    if (page.length < 1000) break;
                    offset += page.length;
                }
                if (offset > 100000) throw new Error("Session key limit exceeded.");
            }
            const leaseStillValid = await authorizeSession(req, true);
            if (!leaseStillValid) {
                return res.status(409).json({ status: false, error: "The WhatsApp session runtime lease expired during restoration." });
            }
            console.log("[SPIDER-API] Session restore completed. Request:", requestId, "keys:", rows.length, "durationMs:", Date.now() - startedAt);
            return res.json({ status: true, creds, keys: rows });
        } catch (error) {
            console.error("[SPIDER-API] Session restore failed. Request:", requestId, "durationMs:", Date.now() - startedAt, "error:", error.message);
            return res.status(502).json({ status: false, error: "Central session restoration failed." });
        }
    });

    app.post("/api/session/logout", sessionRateLimit, async (req, res) => {
        res.set("Cache-Control", "no-store");
        try {
            // Only a valid, delivered Session ID may report its own WhatsApp logout.
            const session = await authorizeSession(req);
            if (!session) return res.status(401).json({ status: false, error: "Session ID is invalid or inactive." });

            const query = new URLSearchParams({
                id: "eq." + session.id,
                session_code: "eq." + session.session_code,
                status: "eq.connected",
                session_id_delivered: "eq.true"
            });
            const updated = await supabase("whatsapp_sessions?" + query.toString(), {
                method: "PATCH",
                body: { status: "logged_out", runtime_lease_owner: null, runtime_lease_expires_at: null, updated_at: new Date().toISOString() },
                headers: { Prefer: "return=representation" }
            });
            if (!Array.isArray(updated) || updated.length !== 1) {
                return res.status(409).json({ status: false, error: "Session status was not changed." });
            }
            console.log("[SPIDER-API] Confirmed WhatsApp logout recorded for a session.");
            return res.json({ status: true });
        } catch (error) {
            console.error("[SPIDER-API] Session logout status update failed:", error.message);
            return res.status(502).json({ status: false, error: "Could not update the session logout status." });
        }
    });

    app.post("/api/session/creds", sessionRateLimit, async (req, res) => {
        res.set("Cache-Control", "no-store");
        try {
            const session = await authorizeSession(req, true);
            if (!session) return res.status(401).json({ status: false, error: "Session ID is invalid or inactive." });
            if (typeof req.body?.creds !== "string" || req.body.creds.length > 2_000_000) {
                return res.status(400).json({ status: false, error: "Invalid credentials payload." });
            }
            JSON.parse(req.body.creds);
            const encrypted = encrypt(req.body.creds, session.id + ":creds");
            const query = new URLSearchParams({
                id: "eq." + session.id,
                session_code: "eq." + session.session_code,
                runtime_lease_owner: "eq." + session.runtime_lease_owner
            });
            const updated = await supabase("whatsapp_sessions?" + query.toString(), {
                method: "PATCH",
                body: { encrypted_creds: encrypted, updated_at: new Date().toISOString() },
                headers: { Prefer: "return=representation" }
            });
            if (!Array.isArray(updated) || updated.length !== 1) {
                return res.status(409).json({ status: false, error: "This SPIDER-MD instance no longer owns the WhatsApp session lease." });
            }
            return res.json({ status: true });
        } catch (error) {
            console.error("[SPIDER-API] Session credential save failed:", error.message);
            return res.status(502).json({ status: false, error: "Could not save session credentials." });
        }
    });

    app.post("/api/session/keys", sessionRateLimit, async (req, res) => {
        res.set("Cache-Control", "no-store");
        try {
            const session = await authorizeSession(req, true);
            if (!session) return res.status(401).json({ status: false, error: "Session ID is invalid or inactive." });
            const entries = req.body?.entries;
            if (!entries || typeof entries !== "object" || Array.isArray(entries) || Object.keys(entries).length > 1000) {
                return res.status(400).json({ status: false, error: "Invalid session-key batch." });
            }
            const upserts = [];
            const deletes = [];
            for (const [type, values] of Object.entries(entries)) {
                if (!/^[a-z0-9-]{1,80}$/i.test(type) || !values || typeof values !== "object" || Array.isArray(values)) {
                    return res.status(400).json({ status: false, error: "Invalid session-key entry." });
                }
                for (const [id, value] of Object.entries(values)) {
                    if (!id || id.length > 500) return res.status(400).json({ status: false, error: "Invalid session-key identifier." });
                    if (value === null) {
                        deletes.push({ type, id });
                    } else {
                        const serialized = JSON.stringify(value);
                        if (serialized === undefined || serialized.length > 1_000_000) {
                            return res.status(400).json({ status: false, error: "Session-key value is too large." });
                        }
                        upserts.push({
                            session_id: session.id,
                            key_type: type,
                            key_id: id,
                            encrypted_value: encrypt(serialized, session.id + ":key:" + type + ":" + id),
                            updated_at: new Date().toISOString()
                        });
                    }
                }
            }
            const encryptedUpserts = upserts.map(row => ({
                key_type: row.key_type,
                key_id: row.key_id,
                encrypted_value: row.encrypted_value,
                updated_at: row.updated_at
            }));
            const synced = await supabase("rpc/sync_whatsapp_session_keys", {
                method: "POST",
                body: {
                    p_session_id: session.id,
                    p_runtime_lease_owner: session.runtime_lease_owner,
                    p_upserts: encryptedUpserts,
                    p_deletes: deletes.map(item => ({
                        key_type: item.type,
                        key_id: item.id
                    }))
                }
            });
            if (
                !synced ||
                Number(synced.saved) !== encryptedUpserts.length ||
                Number(synced.deleted) !== deletes.length
            ) {
                throw new Error("Atomic session-key synchronization returned an unexpected result.");
            }
            return res.json({
                status: true,
                saved: encryptedUpserts.length,
                deleted: deletes.length
            });
        } catch (error) {
            console.error("[SPIDER-API] Session key save failed:", error.message);
            return res.status(502).json({ status: false, error: "Could not synchronize session keys." });
        }
    });
}

module.exports = { registerSessionRoutes, isSessionApiConfigured, getBearerToken: value => String(value || "").replace(/^Bearer\s+/i, "").trim() };
