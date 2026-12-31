
const express = require("express");
const multer = require("multer");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { spawn } = require("child_process");
const youtubeVideo = require("./youtube");
const audioLibrary = require("./audio-library");
const { registerSessionRoutes, isSessionApiConfigured } = require("./session-api");

const app = express();
app.set("trust proxy", 1);
app.use(express.json({ limit: "2mb" }));
registerSessionRoutes(app);

const PORT = process.env.PORT || 3000;
const API_KEY = process.env.API_KEY;
const PUBLIC_BASE_URL = (process.env.PUBLIC_BASE_URL || "https://spider-api-6414.onrender.com").replace(/\/+$/, "");
const MAX_FILE_SIZE = 50 * 1024 * 1024;
const MAX_IMAGE_DIMENSION = 8192;

const uploadDir = path.join(__dirname, "uploads");
const urlUploadDir = path.join(__dirname, "url-uploads");
const outputDir = path.join(__dirname, "outputs");

for (const dir of [uploadDir, urlUploadDir, outputDir]) {
    fs.mkdirSync(dir, { recursive: true });
}

if (!API_KEY) {
    console.error("[SPIDER-API] API_KEY is missing.");
    process.exit(1);
}

const allowedTypes = [
    "video/mp4",
    "video/webm",
    "video/quicktime",
    "video/x-matroska",
    "audio/mpeg",
    "audio/mp4",
    "audio/wav",
    "audio/x-wav",
    "audio/ogg",
    "audio/webm",
    "audio/flac",
    "image/jpeg",
    "image/png",
    "image/webp"
];

// Upload configuration
const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        cb(null, uploadDir);
    },
    filename: (req, file, cb) => {
        const ext = path.extname(file.originalname).toLowerCase();
        cb(null, crypto.randomUUID() + ext);
    }
});

const upload = multer({
    storage,
    limits: {
        fileSize: MAX_FILE_SIZE,
        files: 1
    },
    fileFilter: (req, file, cb) => {
        if (!allowedTypes.includes(file.mimetype)) {
            return cb(new Error("Unsupported media file type."));
        }

        cb(null, true);
    }
});

// Public URL uploads preserve original audio, video, image and document formats.
const safePublicDocumentTypes = new Set([
    "application/pdf", "application/rtf", "application/msword",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.ms-excel",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.ms-powerpoint",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "application/vnd.oasis.opendocument.text",
    "application/vnd.oasis.opendocument.spreadsheet",
    "application/vnd.oasis.opendocument.presentation",
    "application/epub+zip", "application/zip", "application/x-7z-compressed",
    "application/x-rar-compressed", "application/gzip", "application/x-tar",
    "application/json", "application/octet-stream",
    "text/plain", "text/csv", "text/rtf", "text/markdown",
    "text/tab-separated-values"
]);

const blockedPublicExtensions = new Set([
    ".html", ".htm", ".xhtml", ".shtml", ".svg", ".xml",
    ".js", ".mjs", ".cjs", ".css", ".php", ".asp", ".aspx"
]);

function isAllowedPublicUpload(file) {
    const mime = String(file.mimetype || "").toLowerCase();
    const ext = path.extname(file.originalname || "").toLowerCase();
    if (blockedPublicExtensions.has(ext)) return false;
    if (mime.startsWith("audio/") || mime.startsWith("video/")) return true;
    if (mime.startsWith("image/")) return mime !== "image/svg+xml";
    return safePublicDocumentTypes.has(mime);
}

const urlUpload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: MAX_FILE_SIZE, files: 1 },
    fileFilter: (req, file, cb) => {
        if (!isAllowedPublicUpload(file)) {
            return cb(new Error("Unsupported file type. Upload audio, video, image or a supported document."));
        }
        cb(null, true);
    }
});

const URL_UPLOAD_BUCKET = "spider-url-files";

function getSupabaseStorageConfig() {
    const base = String(process.env.SUPABASE_URL || "").replace(/\/+$/, "");
    const key = process.env.SUPABASE_SECRET_KEY;
    return base && key ? { base, key } : null;
}

function storageHeaders(key, extra = {}) {
    return { Authorization: "Bearer " + key, apikey: key, ...extra };
}

// API key protection
function authenticate(req, res, next) {
    const key = req.headers["x-api-key"];

    if (!key || key !== API_KEY) {
        return res.status(401).json({
            status: false,
            error: "Invalid or missing API key."
        });
    }

    next();
}

function createPublicRateLimiter({ limit, windowMs, maxConcurrent }) {
    const windows = new Map();
    let active = 0;

    return (req, res, next) => {
        const now = Date.now();
        const ip = String(req.ip || req.socket?.remoteAddress || "unknown");
        let window = windows.get(ip);

        if (!window || now - window.startedAt >= windowMs) {
            window = { startedAt: now, count: 0 };
            windows.set(ip, window);
        }

        if (window.count >= limit) {
            const retrySeconds = Math.max(
                1,
                Math.ceil((windowMs - (now - window.startedAt)) / 1000)
            );
            res.setHeader("Retry-After", String(retrySeconds));
            return res.status(429).json({
                status: false,
                error: "Shared API rate limit reached. Please try again later."
            });
        }

        if (active >= maxConcurrent) {
            res.setHeader("Retry-After", "30");
            return res.status(503).json({
                status: false,
                error: "Shared API is busy. Please retry shortly."
            });
        }

        window.count += 1;
        active += 1;

        let released = false;
        const release = () => {
            if (released) return;
            released = true;
            active = Math.max(0, active - 1);
        };

        res.once("finish", release);
        res.once("close", release);

        if (windows.size > 5000) {
            for (const [key, value] of windows) {
                if (now - value.startedAt >= windowMs) windows.delete(key);
            }
        }

        next();
    };
}

const publicYoutubeLimit = createPublicRateLimiter({
    limit: 6,
    windowMs: 10 * 60 * 1000,
    maxConcurrent: 2
});
const publicMp3Limit = createPublicRateLimiter({
    limit: 6,
    windowMs: 10 * 60 * 1000,
    maxConcurrent: 2
});
const publicAudioEnhanceLimit = createPublicRateLimiter({
    limit: 6,
    windowMs: 10 * 60 * 1000,
    maxConcurrent: 2
});
const publicUrlUploadLimit = createPublicRateLimiter({
    limit: 8,
    windowMs: 60 * 60 * 1000,
    maxConcurrent: 2
});
const publicGitHubLimit = createPublicRateLimiter({
    limit: 90,
    windowMs: 60 * 1000,
    maxConcurrent: 8
});

// Remove temporary files
async function removeFile(filePath) {
    if (!filePath) return;

    try {
        await fs.promises.unlink(filePath);
    } catch (error) {
        if (error.code !== "ENOENT") {
            console.error("[SPIDER-API] Cleanup error:", error.message);
        }
    }
}

// Run FFmpeg or FFprobe without a shell
function runProcess(command, args) {
    return new Promise((resolve, reject) => {
        const child = spawn(command, args);
        let stdout = "";
        let stderr = "";

        child.stdout.on("data", data => {
            stdout += data.toString();
        });

        child.stderr.on("data", data => {
            stderr += data.toString();
        });

        child.on("error", reject);

        child.on("close", code => {
            if (code === 0) {
                resolve({ stdout, stderr });
            } else {
                reject(
                    new Error(
                        stderr.slice(-3000) || `${command} failed.`
                    )
                );
            }
        });
    });
}

// Read media information
async function getMediaInfo(filePath) {
    const result = await runProcess("ffprobe", [
        "-v", "error",
        "-show_format",
        "-show_streams",
        "-of", "json",
        filePath
    ]);

    const data = JSON.parse(result.stdout);
    const format = data.format || {};

    return {
        filename: format.filename || path.basename(filePath),
        format: format.format_name || "unknown",
        duration: Number(format.duration || 0),
        size: Number(format.size || 0),
        bitrate: Number(format.bit_rate || 0),
        streams: (data.streams || []).map(stream => ({
            type: stream.codec_type,
            codec: stream.codec_name,
            width: stream.width || null,
            height: stream.height || null,
            sampleRate: stream.sample_rate || null,
            channels: stream.channels || null
        }))
    };
}

// Confirm uploaded file is an image
async function getImageInfo(filePath) {
    const info = await getMediaInfo(filePath);
    const imageStream = info.streams.find(
        stream => stream.type === "video"
    );

    if (!imageStream) {
        throw new Error("The uploaded file is not a supported image.");
    }

    return {
        format: info.format,
        width: imageStream.width,
        height: imageStream.height,
        size: info.size,
        codec: imageStream.codec
    };
}

// Validate requested output format
function getImageFormat(value) {
    const format = String(value || "").toLowerCase();

    if (format === "jpeg") return "jpg";

    if (!["jpg", "png", "webp"].includes(format)) {
        throw new Error("Supported image formats: jpg, png and webp.");
    }

    return format;
}

// Build FFmpeg image output arguments
function imageOutputArgs(format, outputPath) {
    if (format === "jpg") {
        return ["-frames:v", "1", "-q:v", "2", "-y", outputPath];
    }

    if (format === "png") {
        return [
            "-frames:v", "1",
            "-compression_level", "6",
            "-y", outputPath
        ];
    }

    return [
        "-frames:v", "1",
        "-c:v", "libwebp",
        "-quality", "90",
        "-y", outputPath
    ];
}

// Public information
app.get("/", (req, res) => {
    res.json({
        name: "SPIDER-API",
        version: "1.5.1",
        status: "online",
        engine: "FFmpeg",
        sessionRestoreConfigured: isSessionApiConfigured()
    });
});

// Health check
app.get("/api/health", (req, res) => {
    res.json({
        status: true,
        message: "SPIDER-API Media, Image and Video Engine is running.",
        version: "1.5.1",
        sessionRestoreConfigured: isSessionApiConfigured()
    });
});

// Serve persistent Supabase-backed aliases while preserving each file's original content type.
app.get(["/:id.:ext", "/uploads/:id.:ext"], async (req, res, next) => {
    const id = String(req.params.id || "");
    const ext = String(req.params.ext || "").toLowerCase();
    if (!/^[a-f0-9]{12}$/.test(id) ||
        !["mp4", "jpg", "jpeg", "png", "webp", "ogg", "mp3", "bin"].includes(ext)) {
        return next();
    }

    const cfg = getSupabaseStorageConfig();
    if (cfg) {
        try {
            const objectUrl = cfg.base + "/storage/v1/object/" +
                URL_UPLOAD_BUCKET + "/" + id + "." + ext;
            const stored = await fetch(objectUrl, {
                headers: storageHeaders(cfg.key)
            });

            if (stored.ok) {
                const data = Buffer.from(await stored.arrayBuffer());
                res.setHeader("Content-Type", stored.headers.get("content-type") || "application/octet-stream");
                res.setHeader("Content-Length", data.length);
                res.setHeader("Content-Disposition", "inline");
                res.setHeader("Cache-Control", "public, max-age=31536000, immutable");
                return res.send(data);
            }

            if (stored.status !== 404) {
                throw new Error("Supabase Storage returned HTTP " + stored.status);
            }
        } catch (error) {
            console.error("[SPIDER-API] Persistent URL retrieval failed:", error.message);
            return res.status(502).json({ status: false, error: "Unable to retrieve stored file." });
        }
    }

    // Keep older local-disk aliases working where those files still exist.
    try {
        const files = await fs.promises.readdir(urlUploadDir);
        const filename = files.find(name => name.startsWith(id + "."));
        if (!filename) return res.status(404).json({ status: false, error: "File not found." });
        res.type(path.extname(filename));
        res.setHeader("Content-Disposition", "inline");
        return res.sendFile(path.join(urlUploadDir, filename));
    } catch (error) {
        return next(error);
    }
});

// Keep direct access to older upload URLs working.
app.use("/uploads", express.static(urlUploadDir, {
    dotfiles: "deny",
    index: false,
    maxAge: "7d",
    immutable: true
}));

// Create a permanent, shareable URL for an uploaded media file.
const urlUploadAccess = (req, res, next) => {
    if (req.path === "/api/url/upload") {
        return authenticate(req, res, next);
    }
    return publicUrlUploadLimit(req, res, next);
};

app.post(
    ["/api/url/upload", "/api/public/url/upload"],
    urlUploadAccess,
    urlUpload.single("media"),
    async (req, res) => {
    if (!req.file) {
        return res.status(400).json({ status: false, error: "No media file uploaded." });
    }

    const cfg = getSupabaseStorageConfig();
    if (!cfg) {
        return res.status(503).json({ status: false, error: "Persistent file storage is not configured." });
    }

    const id = crypto.randomBytes(6).toString("hex");
    const originalExt = path.extname(req.file.originalname || "").toLowerCase();
    const safeExt = /^\.[a-z0-9]{1,8}$/.test(originalExt) &&
        !blockedPublicExtensions.has(originalExt) ? originalExt : ".bin";
    const objectPath = id + safeExt;
    const objectUrl = cfg.base + "/storage/v1/object/" +
        URL_UPLOAD_BUCKET + "/" + objectPath;
    try {
        const uploaded = await fetch(objectUrl, {
            method: "POST",
            headers: storageHeaders(cfg.key, {
                "Content-Type": req.file.mimetype,
                "Cache-Control": "31536000",
                "x-upsert": "false"
            }),
            body: req.file.buffer
        });

        if (!uploaded.ok) {
            const detail = (await uploaded.text()).slice(0, 500);
            throw new Error("Supabase Storage upload returned HTTP " + uploaded.status + ": " + detail);
        }

        const url = PUBLIC_BASE_URL + "/" + objectPath;

        return res.status(201).json({
            status: true,
            message: "File uploaded successfully in its original format.",
            filename: id + safeExt,
            mimeType: req.file.mimetype,
            size: req.file.size,
            url
        });
    } catch (error) {
        console.error("[SPIDER-API] Persistent URL upload failed:", error.message);
        return res.status(502).json({ status: false, error: "Persistent file upload failed." });
    }
});

// Read information from an uploaded media file
app.post(
    "/api/media/info",
    authenticate,
    upload.single("media"),
    async (req, res) => {
        if (!req.file) {
            return res.status(400).json({
                status: false,
                error: "Upload a file using the media field."
            });
        }

        try {
            const info = await getMediaInfo(req.file.path);

            res.json({
                status: true,
                message: "Media information retrieved.",
                data: info
            });
        } catch (error) {
            res.status(400).json({
                status: false,
                error: "Unable to read this media file."
            });
        } finally {
            await removeFile(req.file.path);
        }
    }
);

// Convert uploaded media to MP3 or MP4
app.post(
    "/api/media/convert",
    authenticate,
    upload.single("media"),
    async (req, res) => {
        if (!req.file) {
            return res.status(400).json({
                status: false,
                error: "Upload a file using the media field."
            });
        }

        const inputPath = req.file.path;
        const format = String(req.query.format || "").toLowerCase();

        if (!["mp3", "mp4"].includes(format)) {
            await removeFile(inputPath);

            return res.status(400).json({
                status: false,
                error: "Supported formats: mp3 and mp4."
            });
        }

        const outputPath = path.join(
            outputDir,
            crypto.randomUUID() + "." + format
        );

        try {
            const info = await getMediaInfo(inputPath);
            const hasVideo = info.streams.some(s => s.type === "video");
            const hasAudio = info.streams.some(s => s.type === "audio");

            if (!hasAudio && format === "mp3") {
                throw new Error("The uploaded file has no audio stream.");
            }

            if (!hasVideo && format === "mp4") {
                throw new Error("MP4 conversion requires a video stream.");
            }

            let args;

            if (format === "mp3") {
                args = [
                    "-i", inputPath,
                    "-vn",
                    "-codec:a", "libmp3lame",
                    "-q:a", "2",
                    "-y", outputPath
                ];
            } else {
                args = [
                    "-i", inputPath,
                    "-c:v", "libx264",
                    "-preset", "veryfast",
                    "-crf", "23",
                    "-c:a", "aac",
                    "-b:a", "128k",
                    "-movflags", "+faststart",
                    "-y", outputPath
                ];
            }

            await runProcess("ffmpeg", args);

            res.download(
                outputPath,
                `SPIDER-MD.${format}`,
                async error => {
                    await removeFile(inputPath);
                    await removeFile(outputPath);

                    if (error) {
                        console.error(
                            "[SPIDER-API] Download error:",
                            error.message
                        );
                    }
                }
            );

        } catch (error) {
            await removeFile(inputPath);
            await removeFile(outputPath);

            console.error(
                "[SPIDER-API] Conversion error:",
                error.message
            );

            if (!res.headersSent) {
                res.status(400).json({
                    status: false,
                    error: error.message || "Media conversion failed."
                });
            }
        }
    }
);

// Upload and inspect a media file
app.post(
    "/api/media/upload",
    authenticate,
    upload.single("media"),
    async (req, res) => {
        if (!req.file) {
            return res.status(400).json({
                status: false,
                error: "No media file uploaded."
            });
        }

        try {
            const info = await getMediaInfo(req.file.path);

            res.json({
                status: true,
                message: "Media uploaded successfully.",
                file: {
                    name: req.file.filename,
                    originalName: req.file.originalname,
                    size: req.file.size
                },
                mediaInfo: info
            });
        } catch (error) {
            await removeFile(req.file.path);

            res.status(400).json({
                status: false,
                error: "Unable to inspect the uploaded file."
            });
        }
    }
);

// Get image information
app.post(
    "/api/image/info",
    authenticate,
    upload.single("media"),
    async (req, res) => {
        if (!req.file) {
            return res.status(400).json({
                status: false,
                error: "Upload an image using the media field."
            });
        }

        try {
            if (!req.file.mimetype.startsWith("image/")) {
                throw new Error("Please upload a JPG, PNG or WebP image.");
            }

            const info = await getImageInfo(req.file.path);

            res.json({
                status: true,
                message: "Image information retrieved.",
                data: info
            });
        } catch (error) {
            res.status(400).json({
                status: false,
                error: error.message
            });
        } finally {
            await removeFile(req.file.path);
        }
    }
);

// Convert image format
app.post(
    "/api/image/convert",
    authenticate,
    upload.single("media"),
    async (req, res) => {
        if (!req.file) {
            return res.status(400).json({
                status: false,
                error: "Upload an image using the media field."
            });
        }

        const inputPath = req.file.path;
        let outputPath;

        try {
            if (!req.file.mimetype.startsWith("image/")) {
                throw new Error("Please upload a JPG, PNG or WebP image.");
            }

            const format = getImageFormat(req.query.format);
            await getImageInfo(inputPath);

            outputPath = path.join(
                outputDir,
                crypto.randomUUID() + "." + format
            );

            await runProcess("ffmpeg", [
                "-i", inputPath,
                ...imageOutputArgs(format, outputPath)
            ]);

            res.download(
                outputPath,
                `SPIDER-MD.${format}`,
                async error => {
                    await removeFile(inputPath);
                    await removeFile(outputPath);

                    if (error) {
                        console.error(
                            "[SPIDER-API] Image download error:",
                            error.message
                        );
                    }
                }
            );

        } catch (error) {
            await removeFile(inputPath);
            if (outputPath) await removeFile(outputPath);

            res.status(400).json({
                status: false,
                error: error.message || "Image conversion failed."
            });
        }
    }
);

// Resize image
app.post(
    "/api/image/resize",
    authenticate,
    upload.single("media"),
    async (req, res) => {
        if (!req.file) {
            return res.status(400).json({
                status: false,
                error: "Upload an image using the media field."
            });
        }

        const inputPath = req.file.path;
        let outputPath;

        try {
            if (!req.file.mimetype.startsWith("image/")) {
                throw new Error("Please upload a JPG, PNG or WebP image.");
            }

            const width = Number(req.query.width);
            const height = Number(req.query.height);

            if (
                !Number.isInteger(width) ||
                !Number.isInteger(height) ||
                width < 1 ||
                height < 1 ||
                width > MAX_IMAGE_DIMENSION ||
                height > MAX_IMAGE_DIMENSION
            ) {
                throw new Error(
                    `Width and height must be integers between 1 and ${MAX_IMAGE_DIMENSION}.`
                );
            }

            const format = getImageFormat(
                req.query.format || "jpg"
            );

            await getImageInfo(inputPath);

            outputPath = path.join(
                outputDir,
                crypto.randomUUID() + "." + format
            );

            const scaleFilter =
                `scale=${width}:${height}:force_original_aspect_ratio=decrease,` +
                `pad=${width}:${height}:(ow-iw)/2:(oh-ih)/2`;

            await runProcess("ffmpeg", [
                "-i", inputPath,
                "-vf", scaleFilter,
                ...imageOutputArgs(format, outputPath)
            ]);

            res.download(
                outputPath,
                `SPIDER-MD-${width}x${height}.${format}`,
                async error => {
                    await removeFile(inputPath);
                    await removeFile(outputPath);

                    if (error) {
                        console.error(
                            "[SPIDER-API] Resize download error:",
                            error.message
                        );
                    }
                }
            );

        } catch (error) {
            await removeFile(inputPath);
            if (outputPath) await removeFile(outputPath);

            res.status(400).json({
                status: false,
                error: error.message || "Image resizing failed."
            });
        }
    }
);

// SPIDER image enhancement
app.post(
    "/api/image/enhance",
    authenticate,
    upload.single("media"),
    async (req, res) => {
        if (!req.file) {
            return res.status(400).json({
                status: false,
                error: "Upload an image using the media field."
            });
        }

        const inputPath = req.file.path;
        let outputPath;

        try {
            if (!req.file.mimetype.startsWith("image/")) {
                throw new Error("Please upload a JPG, PNG or WebP image.");
            }

            const info = await getImageInfo(inputPath);
            const scale = Math.max(info.width, info.height) <= 4096 ? 2 : 1;

            outputPath = path.join(
                outputDir,
                crypto.randomUUID() + ".jpg"
            );

            const filter =
                "hqdn3d=1.5:1.5:3:3," +
                "unsharp=5:5:0.7:3:3:0.3," +
                "eq=contrast=1.05:brightness=0.01:saturation=1.04," +
                "scale=iw*" + scale + ":ih*" + scale + ":flags=lanczos";

            await runProcess("ffmpeg", [
                "-i", inputPath,
                "-vf", filter,
                "-frames:v", "1",
                "-q:v", "2",
                "-y", outputPath
            ]);

            res.download(
                outputPath,
                "SPIDER-ENHANCED.jpg",
                async error => {
                    await removeFile(inputPath);
                    await removeFile(outputPath);

                    if (error) {
                        console.error("[SPIDER-API] Enhancement download error:", error.message);
                    }
                }
            );

        } catch (error) {
            await removeFile(inputPath);
            if (outputPath) await removeFile(outputPath);

            if (!res.headersSent) {
                res.status(400).json({
                    status: false,
                    error: error.message || "Image enhancement failed."
                });
            }
        }
    }
);


 // SPIDER-MD MP3 converter. Keep the legacy route authenticated; expose a
// narrowly rate-limited public route so bot deployers need no shared API key.
const mp3Access = (req, res, next) => {
    if (req.path === "/api/media/mp3") {
        return authenticate(req, res, next);
    }
    return publicMp3Limit(req, res, next);
};

app.post(
    ["/api/media/mp3", "/api/public/media/mp3"],
    mp3Access,
    upload.single("media"),
    async (req, res) => {
    if (!req.file) {
        return res.status(400).json({ status: false, error: "No audio or video uploaded." });
    }

    const inputPath = req.file.path;
    const coverPath = path.join(__dirname, "assets", "spider-cover.jpg");
    const outputPath = path.join(outputDir, crypto.randomUUID() + ".mp3");
    const startedAt = Date.now();

    try {
        if (!fs.existsSync(coverPath)) {
            throw new Error("SPIDER-MD cover image is missing.");
        }

        const info = await getMediaInfo(inputPath);
        if (!info.streams.some(stream => stream.type === "audio")) {
            throw new Error("This file does not contain an audio stream.");
        }
        if (
            req.path === "/api/public/media/mp3" &&
            info.duration > 30 * 60
        ) {
            throw new Error("Public MP3 conversion is limited to media up to 30 minutes.");
        }

        if (req.path === "/api/public/media/mp3") {
            console.info("[SPIDER-API] Public MP3 conversion started.", {
                inputBytes: req.file.size,
                durationSeconds: Math.round(info.duration)
            });
        }

        await runProcess("ffmpeg", [
            "-i", inputPath,
            "-i", coverPath,
            "-map", "0:a:0",
            "-map", "1:v:0",
            "-c:a", "libmp3lame",
            "-b:a", "192k",
            "-c:v", "mjpeg",
            "-disposition:v", "attached_pic",
            "-id3v2_version", "3",
            "-metadata", "title=SPIDER-MD",
            "-metadata", "artist=BLIX-XER",
            "-metadata", "album=SPIDER-MD/BLIX-XER",
            "-metadata:s:v", "title=Album cover",
            "-metadata:s:v", "comment=Cover (front)",
            "-y", outputPath
        ]);

        if (req.path === "/api/public/media/mp3") {
            console.info("[SPIDER-API] Public MP3 conversion completed.", {
                durationMs: Date.now() - startedAt,
                inputBytes: req.file.size
            });
        }

        res.download(outputPath, "SPIDER-MD-BLIX-XER.mp3", async error => {
            await removeFile(inputPath);
            await removeFile(outputPath);
            if (error) console.error("[SPIDER-API] MP3 send error:", error.message);
        });
    } catch (error) {
        await removeFile(inputPath);
        await removeFile(outputPath);
        if (!res.headersSent) {
            res.status(400).json({ status: false, error: error.message || "MP3 conversion failed." });
        }
    }
});

// Public audio enhancement for SPIDER-MD forks. Uses a narrow, rate-limited
// endpoint so bot deployments do not need a shared API key.
// Public audio effects for SPIDER-MD external audio-tools plugin.
const AUDIO_EFFECT_FILTERS = {
    // Strong low-frequency boost with headroom protection.
    bass: "bass=g=15:f=90:w=0.8,volume=1.25,alimiter=limit=0.97",
    slow: "asetrate=44100*0.8,aresample=44100",
    slowmo: "asetrate=44100*0.8,aresample=44100",
    blown: "acrusher=bits=8:mode=log:aa=1",
    deep: "asetrate=44100*0.85,aresample=44100",
    // Louder output with compression and a final peak limiter.
    volume: "volume=2.2,acompressor=threshold=-18dB:ratio=3:attack=10:release=120,alimiter=limit=0.97",
    fast: "atempo=1.25",
    fat: "bass=g=9:f=110:w=0.9,extrastereo=m=1.5,alimiter=limit=0.97",
    nightcore: "asetrate=44100*1.25,aresample=44100",
    reverse: "areverse",
    squirrel: "asetrate=44100*1.5,aresample=44100",
    echo: "aecho=0.8:0.9:1000:0.3",
    whisper: "highpass=f=200,lowpass=f=5000,acompressor=threshold=-24dB:ratio=3:attack=5:release=50,volume=0.7",
    tremolo: "tremolo=f=5:d=0.7",
    pitch: "asetrate=44100*1.1,aresample=44100",
    underwater: "highpass=f=100,lowpass=f=450,aecho=0.8:0.88:60:0.4",
    distort: "acrusher=bits=6:mix=0.7",
    reverb: "aecho=0.8:0.88:60|120|180:0.4|0.3|0.2",
    robot: "tremolo=f=35:d=0.8,aecho=0.8:0.88:20:0.5",
    chipmunk: "asetrate=44100*1.5,aresample=44100"
};

app.post(
    "/api/public/audio/effect",
    publicAudioEnhanceLimit,
    upload.single("media"),
    async (req, res) => {
        if (!req.file) {
            return res.status(400).json({ status: false, error: "Upload an audio file using the media field." });
        }

        const inputPath = req.file.path;
        const outputPath = path.join(outputDir, crypto.randomUUID() + ".mp3");
        const startedAt = Date.now();
        const effect = String(req.body?.effect || "").trim().toLowerCase();

        try {
            if (!req.file.mimetype.startsWith("audio/")) {
                throw new Error("Please reply to an audio message. Video and other files are not supported.");
            }

            if (!Object.hasOwn(AUDIO_EFFECT_FILTERS, effect)) {
                throw new Error("Unsupported audio effect.");
            }

            const info = await getMediaInfo(inputPath);
            if (!info.streams.some(stream => stream.type === "audio")) {
                throw new Error("This file does not contain an audio stream.");
            }
            if (info.duration > 30 * 60) {
                throw new Error("Audio effects are limited to files up to 30 minutes.");
            }

            const filter = AUDIO_EFFECT_FILTERS[effect];
            const filters = effect === "ae"
                ? "highpass=f=70,lowpass=f=16000,afftdn=nf=-25,dynaudnorm=f=150:g=12,alimiter=limit=0.95"
                : filter;

            await runProcess("ffmpeg", [
                "-i", inputPath,
                "-map", "0:a:0",
                "-vn",
                "-af", filters,
                "-c:a", "libmp3lame",
                "-b:a", "192k",
                "-ar", "44100",
                "-y", outputPath
            ]);

            console.info("[SPIDER-API] Public audio effect completed.", {
                effect,
                durationMs: Date.now() - startedAt,
                inputBytes: req.file.size,
                durationSeconds: Math.round(info.duration)
            });

            res.download(outputPath, `SPIDER-MD-${effect.toUpperCase()}.mp3`, async error => {
                await removeFile(inputPath);
                await removeFile(outputPath);
                if (error) console.error("[SPIDER-API] Audio effect send error:", error.message);
            });
        } catch (error) {
            await removeFile(inputPath);
            await removeFile(outputPath);
            console.error("[SPIDER-API] Public audio effect failed:", error.message);
            if (!res.headersSent) {
                res.status(400).json({ status: false, error: error.message || "Audio effect failed." });
            }
        }
    }
);

// Public audio enhancement for SPIDER-MD forks. Uses a narrow, rate-limited
// endpoint so bot deployments do not need a shared API key.
app.post(
    "/api/public/audio/enhance",
    publicAudioEnhanceLimit,
    upload.single("media"),
    async (req, res) => {
        if (!req.file) {
            return res.status(400).json({ status: false, error: "Upload an audio file using the media field." });
        }

        const inputPath = req.file.path;
        const outputPath = path.join(outputDir, crypto.randomUUID() + ".mp3");
        const startedAt = Date.now();

        try {
            if (!req.file.mimetype.startsWith("audio/")) {
                throw new Error("Please reply to an audio message. Video and other files are not supported.");
            }

            const info = await getMediaInfo(inputPath);
            if (!info.streams.some(stream => stream.type === "audio")) {
                throw new Error("This file does not contain an audio stream.");
            }
            if (info.duration > 30 * 60) {
                throw new Error("Audio enhancement is limited to files up to 30 minutes.");
            }

            await runProcess("ffmpeg", [
                "-i", inputPath,
                "-map", "0:a:0",
                "-vn",
                "-af", "highpass=f=45,lowpass=f=18000,afftdn=nf=-25,acompressor=threshold=-20dB:ratio=2.5:attack=20:release=250,dynaudnorm=f=150:g=10:p=0.9,alimiter=limit=0.97",
                "-c:a", "libmp3lame",
                "-b:a", "192k",
                "-ar", "44100",
                "-y", outputPath
            ]);

            console.info("[SPIDER-API] Public audio enhancement completed.", {
                durationMs: Date.now() - startedAt,
                inputBytes: req.file.size,
                durationSeconds: Math.round(info.duration)
            });

            res.download(outputPath, "SPIDER-MD-AE.mp3", async error => {
                await removeFile(inputPath);
                await removeFile(outputPath);
                if (error) console.error("[SPIDER-API] Audio enhancement send error:", error.message);
            });
        } catch (error) {
            await removeFile(inputPath);
            await removeFile(outputPath);
            console.error("[SPIDER-API] Audio enhancement failed:", error.message);
            if (!res.headersSent) {
                res.status(400).json({ status: false, error: error.message || "Audio enhancement failed." });
            }
        }
    }
);

// YouTube video endpoint (authorized videos only)
app.get("/api/youtube/video", authenticate, youtubeVideo);
app.get("/api/public/youtube/video", publicYoutubeLimit, youtubeVideo);

// Private audio library (Supabase Storage + metadata)
app.use("/api/audio", authenticate, audioLibrary);


const githubCompareCache = new Map();

// Public, cached GitHub comparison for forked SPIDER-MD deployments.
// The optional token belongs only on this central API service, never in bot forks.
app.get("/api/public/github/compare", publicGitHubLimit, async (req, res) => {
    const repo = String(req.query.repo || "").trim();
    const base = String(req.query.base || "").trim();
    const head = String(req.query.head || "main").trim();

    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo)) {
        return res.status(400).json({ status: false, error: "Invalid repository name." });
    }
    if (!/^[a-fA-F0-9]{7,40}$/.test(base)) {
        return res.status(400).json({ status: false, error: "Invalid base commit SHA." });
    }
    if (
        !/^[A-Za-z0-9._/-]{1,100}$/.test(head) ||
        head.startsWith("/") ||
        head.endsWith("/") ||
        head.includes("..")
    ) {
        return res.status(400).json({ status: false, error: "Invalid branch name." });
    }

    const cacheKey = `${repo}:${base}:${head}`;
    const cached = githubCompareCache.get(cacheKey);
    if (cached && cached.expiresAt > Date.now()) {
        res.setHeader("Cache-Control", "public, max-age=30");
        return res.json(cached.result);
    }

    try {
        const headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "SPIDER-API-GitHub-Proxy"
        };
        const token = String(process.env.GITHUB_TOKEN || "").trim();
        if (token) headers.Authorization = `Bearer ${token}`;

        const compareUrl =
            `https://api.github.com/repos/${repo}/compare/${base}...${encodeURIComponent(head)}`;
        const response = await fetch(compareUrl, {
            headers,
            signal: AbortSignal.timeout(15000)
        });
        const comparison = await response.json().catch(() => ({}));

        if (!response.ok) {
            if (response.status === 403 || response.status === 429) {
                return res.status(503).json({
                    status: false,
                    error: token
                        ? "GitHub temporarily rate-limited the shared updater."
                        : "GitHub rate limit reached. The SPIDER-API maintainer can add one central GITHUB_TOKEN to this service."
                });
            }
            return res.status(response.status === 404 ? 404 : 502).json({
                status: false,
                error: comparison?.message || "GitHub comparison failed."
            });
        }

        // The GitHub compare response does not guarantee a head_commit field.
        // Resolve the requested branch/ref explicitly so update checks work even
        // when there are zero commits ahead of the deployed revision.
        const headResponse = await fetch(
            `https://api.github.com/repos/${repo}/commits/${encodeURIComponent(head)}`,
            {
                headers,
                signal: AbortSignal.timeout(15000)
            }
        );
        const headCommit = await headResponse.json().catch(() => ({}));
        const latestCommit = String(
            headCommit?.sha ||
            comparison?.commits?.[comparison.commits.length - 1]?.sha ||
            ""
        );

        if (!headResponse.ok && !latestCommit) {
            return res.status(headResponse.status === 403 || headResponse.status === 429 ? 503 : 502).json({
                status: false,
                error: headCommit?.message || "GitHub could not resolve the requested branch head."
            });
        }

        const result = {
            status: true,
            latestCommit,
            aheadBy: Number(comparison?.ahead_by || 0),
            commits: Array.isArray(comparison?.commits)
                ? comparison.commits.slice(0, 35)
                : []
        };

        if (!result.latestCommit) {
            return res.status(502).json({
                status: false,
                error: "GitHub did not return the branch head commit."
            });
        }

        githubCompareCache.set(cacheKey, {
            result,
            expiresAt: Date.now() + 60_000
        });

        if (githubCompareCache.size > 1000) {
            const now = Date.now();
            for (const [key, value] of githubCompareCache) {
                if (value.expiresAt <= now) githubCompareCache.delete(key);
            }
            while (githubCompareCache.size > 1000) {
                githubCompareCache.delete(githubCompareCache.keys().next().value);
            }
        }

        res.setHeader("Cache-Control", "public, max-age=30");
        return res.json(result);
    } catch (error) {
        console.error("[SPIDER-API] GitHub comparison failed:", error.message);
        return res.status(502).json({
            status: false,
            error: "Unable to reach GitHub right now."
        });
    }
});

// Handle upload and server errors
app.use((err, req, res, next) => {
    console.error("[SPIDER-API] Error:", err.message);

    if (req.file && req.file.path) {
        removeFile(req.file.path);
    }

    if (!res.headersSent) {
        res.status(400).json({
            status: false,
            error: err.message || "Request failed."
        });
    }
});

app.listen(PORT, "0.0.0.0", () => {
    console.log("--------------------------------");
    console.log("       SPIDER-API ONLINE");
    console.log("--------------------------------");
    console.log("Version: 1.5.1");
    console.log("Engine: FFmpeg");
    console.log("Port:", PORT);
    console.log("Address: http://127.0.0.1:" + PORT);
});
