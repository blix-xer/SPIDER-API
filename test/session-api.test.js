const test = require("node:test");
const assert = require("node:assert/strict");

const {
    registerSessionRoutes
} = require("../session-api");

function createResponse() {
    return {
        headers: {},
        statusCode: 200,
        set(name, value) {
            this.headers[name] = value;
            return this;
        },
        status(code) {
            this.statusCode = code;
            return this;
        },
        json(value) {
            this.body = value;
            return this;
        }
    };
}

test("retries a transient Supabase failure before saving session credentials", async () => {
    const originalFetch = global.fetch;
    const originalEnv = {
        SUPABASE_URL: process.env.SUPABASE_URL,
        SUPABASE_SERVICE_ROLE_KEY: process.env.SUPABASE_SERVICE_ROLE_KEY,
        SESSION_ENCRYPTION_KEY: process.env.SESSION_ENCRYPTION_KEY
    };

    process.env.SUPABASE_URL = "https://supabase.example.test";
    process.env.SUPABASE_SERVICE_ROLE_KEY = "test-service-role-key";
    process.env.SESSION_ENCRYPTION_KEY = "a".repeat(64);

    let credentialSaveAttempts = 0;
    const calls = [];

    global.fetch = async (url, options = {}) => {
        calls.push({ url, method: options.method || "GET" });

        if (String(url).includes("/whatsapp_sessions?") && (options.method || "GET") !== "PATCH") {
            return new Response(JSON.stringify([{
                id: "00000000-0000-4000-8000-000000000001",
                session_code: "Blix-xer:0123456789",
                status: "connected",
                session_id_delivered: true,
                encrypted_creds: "test",
                runtime_lease_owner: "00000000-0000-4000-8000-000000000002",
                runtime_lease_expires_at: new Date(Date.now() + 60_000).toISOString()
            }]), {
                status: 200,
                headers: { "content-type": "application/json" }
            });
        }

        if (String(url).includes("/whatsapp_sessions?") && options.method === "PATCH") {
            credentialSaveAttempts++;
            if (credentialSaveAttempts === 1) {
                return new Response("temporarily unavailable", { status: 503 });
            }
            return new Response(JSON.stringify([{ id: "00000000-0000-4000-8000-000000000001" }]), {
                status: 200,
                headers: { "content-type": "application/json" }
            });
        }

        if (options.method === "PATCH") {
            credentialSaveAttempts++;
            if (credentialSaveAttempts === 1) {
                return new Response("temporarily unavailable", { status: 503 });
            }
            return new Response(JSON.stringify([{ id: "00000000-0000-4000-8000-000000000001" }]), {
                status: 200,
                headers: { "content-type": "application/json" }
            });
        }

        throw new Error("Unexpected test request");
    };

    try {
        const routes = new Map();
        const app = {
            post(path, ...handlers) {
                routes.set(path, handlers[handlers.length - 1]);
            }
        };
        registerSessionRoutes(app);

        const handler = routes.get("/api/session/creds");
        assert.equal(typeof handler, "function");

        const req = {
            body: { creds: JSON.stringify({ registered: true }) },
            get(name) {
                if (name.toLowerCase() === "authorization") return "Bearer Blix-xer:0123456789";
                if (name.toLowerCase() === "x-spider-session-lease") return "00000000-0000-4000-8000-000000000002";
                return "";
            }
        };
        const res = createResponse();

        await handler(req, res);

        assert.equal(res.statusCode, 200);
        assert.deepEqual(res.body, { status: true });
        assert.equal(credentialSaveAttempts, 2);
        assert.equal(calls.length, 3);
    } finally {
        global.fetch = originalFetch;
        for (const [key, value] of Object.entries(originalEnv)) {
            if (value === undefined) delete process.env[key];
            else process.env[key] = value;
        }
    }
});


test("acquires a database-backed runtime lease for a connected session", async () => {
    const originalFetch = global.fetch;
    const originalEnv = {
        SUPABASE_URL: process.env.SUPABASE_URL,
        SUPABASE_SERVICE_ROLE_KEY: process.env.SUPABASE_SERVICE_ROLE_KEY,
        SESSION_ENCRYPTION_KEY: process.env.SESSION_ENCRYPTION_KEY
    };
    process.env.SUPABASE_URL = "https://supabase.example.test";
    process.env.SUPABASE_SERVICE_ROLE_KEY = "test-service-role-key";
    process.env.SESSION_ENCRYPTION_KEY = "a".repeat(64);

    const owner = "00000000-0000-4000-8000-000000000003";
    let patchUrl = "";
    global.fetch = async (url, options = {}) => {
        if (String(url).includes("/whatsapp_sessions?") && (options.method || "GET") === "GET") {
            return new Response(JSON.stringify([{
                id: "00000000-0000-4000-8000-000000000001",
                session_code: "Blix-xer:0123456789",
                status: "connected",
                session_id_delivered: true,
                encrypted_creds: "test"
            }]), { status: 200, headers: { "content-type": "application/json" } });
        }
        if (String(url).includes("/whatsapp_sessions?") && options.method === "PATCH") {
            patchUrl = String(url);
            return new Response(JSON.stringify([{
                runtime_lease_owner: owner,
                runtime_lease_expires_at: new Date(Date.now() + 90_000).toISOString()
            }]), { status: 200, headers: { "content-type": "application/json" } });
        }
        throw new Error("Unexpected test request");
    };

    try {
        const routes = new Map();
        const app = { post(path, ...handlers) { routes.set(path, handlers[handlers.length - 1]); } };
        registerSessionRoutes(app);
        const handler = routes.get("/api/session/lease/acquire");
        assert.equal(typeof handler, "function");
        const req = {
            body: { owner },
            get(name) { return name.toLowerCase() === "authorization" ? "Bearer Blix-xer:0123456789" : ""; }
        };
        const res = createResponse();
        await handler(req, res);
        assert.equal(res.statusCode, 200);
        assert.equal(res.body.status, true);
        assert.match(patchUrl, /runtime_lease_owner/);
        assert.match(patchUrl, /or=/);
    } finally {
        global.fetch = originalFetch;
        for (const [key, value] of Object.entries(originalEnv)) {
            if (value === undefined) delete process.env[key];
            else process.env[key] = value;
        }
    }
});
