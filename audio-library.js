const express = require("express");
const multer = require("multer");
const crypto = require("crypto");
const path = require("path");

const router = express.Router();
const upload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: 50 * 1024 * 1024, files: 1 },
    fileFilter: (req, file, cb) => {
        const allowed = [
            "audio/mpeg", "audio/mp4", "audio/aac",
            "audio/ogg", "audio/opus", "audio/wav", "audio/flac"
        ];
        if (!allowed.includes(file.mimetype)) {
            return cb(new Error("Unsupported audio format."));
        }
        cb(null, true);
    }
});

const BUCKET = "spider-audio-private";

function config(res) {
    const base = String(process.env.SUPABASE_URL || "").replace(/\/+$/, "");
    const key = process.env.SUPABASE_SECRET_KEY;
    if (!base || !key) {
        res.status(503).json({ status: false, error: "Private audio library is not configured on SPIDER-API." });
        return null;
    }
    return { base, key };
}

function headers(key, extra = {}) {
    return { Authorization: "Bearer " + key, apikey: key, ...extra };
}

function encodedPath(value) {
    return String(value).split("/").map(encodeURIComponent).join("/");
}

router.get("/search", async (req, res) => {
    const cfg = config(res);
    if (!cfg) return;
    const query = String(req.query.q || "").trim().slice(0, 100);
    if (!query) return res.status(400).json({ status: false, error: "Provide a track name or artist in q." });

    try {
        const safeQuery = query.replace(/[(),]/g, " ");
        const params = new URLSearchParams({
            select: "id,title,artist,album,duration_seconds,mime_type,file_size_bytes",
            is_active: "eq.true",
            or: "(title.ilike.*" + safeQuery + "*,artist.ilike.*" + safeQuery + "*)",
            limit: "8"
        });
        const response = await fetch(cfg.base + "/rest/v1/spider_audio_tracks?" + params.toString(), {
            headers: headers(cfg.key)
        });
        if (!response.ok) throw new Error("Supabase search returned HTTP " + response.status);
        const tracks = await response.json();
        return res.json({ status: true, count: tracks.length, tracks });
    } catch (error) {
        console.error("[SPIDER-API] Audio search failed:", error.message);
        return res.status(502).json({ status: false, error: "Audio library search failed." });
    }
});

router.post("/upload", upload.single("audio"), async (req, res) => {
    const cfg = config(res);
    if (!cfg) return;
    const file = req.file;
    const allowed = new Set(["audio/mpeg", "audio/mp4", "audio/aac", "audio/ogg", "audio/opus", "audio/wav", "audio/flac"]);
    if (!file || !allowed.has(file.mimetype)) {
        return res.status(400).json({ status: false, error: "Upload a supported audio file using the audio field." });
    }

    const title = String(req.body.title || "").trim().slice(0, 200);
    const artist = String(req.body.artist || "Unknown artist").trim().slice(0, 200);
    const album = String(req.body.album || "").trim().slice(0, 200) || null;
    const rightsNote = String(req.body.rights_note || "").trim().slice(0, 1000);
    const sourceReference = String(req.body.source_reference || "").trim().slice(0, 1000) || null;
    if (!title || rightsNote.length < 5) {
        return res.status(400).json({ status: false, error: "title and rights_note are required; explain your permission to store and share this audio." });
    }

    const extension = path.extname(file.originalname || "").toLowerCase().replace(/[^.a-z0-9]/g, "").slice(0, 10);
    const objectPath = crypto.randomUUID() + (extension || ".audio");
    const storageUrl = cfg.base + "/storage/v1/object/" + BUCKET + "/" + encodedPath(objectPath);
    let uploaded = false;

    try {
        const storageResponse = await fetch(storageUrl, {
            method: "POST",
            headers: headers(cfg.key, { "Content-Type": file.mimetype, "x-upsert": "false" }),
            body: file.buffer
        });
        if (!storageResponse.ok) throw new Error("Supabase Storage upload returned HTTP " + storageResponse.status);
        uploaded = true;

        const metadataResponse = await fetch(cfg.base + "/rest/v1/spider_audio_tracks", {
            method: "POST",
            headers: headers(cfg.key, { "Content-Type": "application/json", Prefer: "return=representation" }),
            body: JSON.stringify([{
                title,
                artist: artist || "Unknown artist",
                album,
                object_path: objectPath,
                mime_type: file.mimetype,
                file_size_bytes: file.size,
                rights_note: rightsNote,
                source_reference: sourceReference
            }])
        });
        if (!metadataResponse.ok) throw new Error("Supabase metadata insert returned HTTP " + metadataResponse.status);
        const rows = await metadataResponse.json();
        return res.status(201).json({ status: true, message: "Audio added to the private library.", track: rows[0] });
    } catch (error) {
        if (uploaded) await fetch(storageUrl, { method: "DELETE", headers: headers(cfg.key) }).catch(() => {});
        console.error("[SPIDER-API] Audio upload failed:", error.message);
        return res.status(502).json({ status: false, error: "Audio upload failed. Check SPIDER-API Supabase configuration and Storage availability." });
    }
});

router.get("/:id", async (req, res) => {
    const cfg = config(res);
    if (!cfg) return;
    const id = String(req.params.id || "");
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(id)) {
        return res.status(400).json({ status: false, error: "Invalid track id." });
    }

    try {
        const params = new URLSearchParams({
            select: "title,artist,object_path,mime_type",
            id: "eq." + id,
            is_active: "eq.true",
            limit: "1"
        });
        const metadataResponse = await fetch(cfg.base + "/rest/v1/spider_audio_tracks?" + params.toString(), {
            headers: headers(cfg.key)
        });
        if (!metadataResponse.ok) throw new Error("Metadata lookup returned HTTP " + metadataResponse.status);
        const rows = await metadataResponse.json();
        if (!rows.length) return res.status(404).json({ status: false, error: "Track not found in the private library." });

        const track = rows[0];
        const fileResponse = await fetch(cfg.base + "/storage/v1/object/" + BUCKET + "/" + encodedPath(track.object_path), {
            headers: headers(cfg.key)
        });
        if (!fileResponse.ok) throw new Error("Private audio retrieval returned HTTP " + fileResponse.status);

        const audio = Buffer.from(await fileResponse.arrayBuffer());
        res.setHeader("Content-Type", track.mime_type);
        res.setHeader("Content-Length", audio.length);
        res.setHeader("Content-Disposition", 'inline; filename="SPIDER-MD-audio"');
        res.setHeader("Cache-Control", "private, no-store");
        return res.send(audio);
    } catch (error) {
        console.error("[SPIDER-API] Audio retrieval failed:", error.message);
        return res.status(502).json({ status: false, error: "Audio retrieval failed." });
    }
});

module.exports = router;
