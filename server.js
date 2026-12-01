const express = require("express");
const session = require("express-session");
const FileStore = require("session-file-store")(session);
const bcrypt = require("bcryptjs");
const multer = require("multer");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;
const DB_FILE = path.join(__dirname, "database.json");
const UPLOAD_DIR = path.join(__dirname, "uploads");
const SESSION_DIR = path.join(__dirname, "sessions");

for (const dir of [UPLOAD_DIR, SESSION_DIR]) {
    if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    }
}

const SECRET_FILE = path.join(__dirname, ".session-secret");

if (!fs.existsSync(SECRET_FILE)) {
    fs.writeFileSync(
        SECRET_FILE,
        crypto.randomBytes(48).toString("hex"),
        { mode: 0o600 }
    );
}

app.use(express.json({ limit: "1mb" }));

app.use(session({
    store: new FileStore({ path: SESSION_DIR, retries: 0, logFn: function () {} }),
    secret: fs.readFileSync(SECRET_FILE, "utf8"),
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        sameSite: "lax",
        secure: false,
        maxAge: 7 * 24 * 60 * 60 * 1000
    }
}));
app.use("/media", express.static(UPLOAD_DIR));
// DATABASE
function loadDB() {
    const data = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));

    const sections = [
        "users", "requests", "messages",
        "posts", "likes", "comments", "stories"
    ];

    for (const key of sections) {
        if (!Array.isArray(data[key])) data[key] = [];
    }

    return data;
}

if (!fs.existsSync(DB_FILE)) {
    fs.writeFileSync(DB_FILE, JSON.stringify({
        users: [], requests: [], messages: [],
        posts: [], likes: [], comments: [], stories: []
    }, null, 2), { mode: 0o600 });
}
let db = loadDB();

function saveDB() {
    const temp = DB_FILE + ".tmp";

    fs.writeFileSync(temp, JSON.stringify(db, null, 2), {
        mode: 0o600
    });

    fs.renameSync(temp, DB_FILE);
}

function makeId() {
    return Date.now().toString() +
        crypto.randomBytes(8).toString("hex");
}

function requireLogin(req, res, next) {
    if (!req.session.userId) {
        return res.status(401).json({ error: "Please login first." });
    }
    next();
}

function areFriends(a, b) {
    return db.requests.some(r =>
        r.status === "accepted" &&
        ((r.from === a && r.to === b) ||
         (r.from === b && r.to === a))
    );
}

// FILE UPLOAD
const storage = multer.diskStorage({
    destination: (req, file, cb) => cb(null, UPLOAD_DIR),
    filename: (req, file, cb) => {
        cb(null, makeId() + path.extname(file.originalname).toLowerCase());
    }
});

const upload = multer({
    storage,
    limits: { fileSize: 10 * 1024 * 1024 },
    fileFilter: (req, file, cb) => {
        const allowed = [
            "image/jpeg", "image/png", "image/webp",
            "image/gif", "video/mp4", "video/webm"
        ];

        if (!allowed.includes(file.mimetype)) {
            return cb(new Error("Unsupported file type."));
        }

        cb(null, true);
    }
});

// REGISTER
app.post("/api/register", async (req, res) => {
    try {
        const username = String(req.body.username || "")
            .trim().toLowerCase();
        const password = String(req.body.password || "");

        if (!/^[a-z0-9_]{3,20}$/.test(username)) {
            return res.status(400).json({
                error: "Username must be 3-20 characters."
            });
        }

        if (password.length < 8) {
            return res.status(400).json({
                error: "Password must be at least 8 characters."
            });
        }

        if (db.users.some(u => u.username.toLowerCase() === username)) {
            return res.status(409).json({
                error: "Username already exists."
            });
        }

        const hashed = await bcrypt.hash(password, 12);

        const user = {
            id: makeId(),
            username,
            password: hashed,
            bio: "",
            profilePhoto: null,
            createdAt: new Date().toISOString()
        };

        db.users.push(user);
        saveDB();

        req.session.regenerate(err => {
            if (err) {
                return res.status(500).json({ error: "Session failed." });
            }

            req.session.userId = user.id;

            res.json({
                message: "Account created.",
                user: { id: user.id, username: user.username }
            });
        });
    } catch (error) {
    console.error("REGISTER ERROR:", error);
    res.status(500).json({ error: error.message });
}
});

//OGIN
app.post("/api/login", async (req, res) => {
    const username = String(req.body.username || "")
        .trim().toLowerCase();
    const password = String(req.body.password || "");

    const user = db.users.find(u => u.username.toLowerCase() === username);

    if (!user || !(await bcrypt.compare(password, user.password))) {
        return res.status(401).json({
            error: "Invalid username or password."
        });
    }

    req.session.regenerate(err => {
        if (err) return res.status(500).json({ error: "Login failed." });

        req.session.userId = user.id;

        res.json({
            message: "Login successful.",
            user: { id: user.id, username: user.username }
        });
    });
});

// CURRENT USER
app.get("/api/me", requireLogin, (req, res) => {
    const user = db.users.find(u => u.id === req.session.userId);

    if (!user) return res.status(404).json({ error: "User not found." });

    res.json({
        id: user.id,
        username: user.username,
        bio: user.bio || "",
        profilePhoto: user.profilePhoto || null
    });
});

// LOGOUT
app.post("/api/logout", requireLogin, (req, res) => {
    req.session.destroy(() => {
        res.clearCookie("connect.sid");
        res.json({ message: "Logged out." });
    });
});

// SEARCH USERS
app.get("/api/users", requireLogin, (req, res) => {
    const q = String(req.query.q || "").toLowerCase();

    const users = db.users
        .filter(u => u.id !== req.session.userId &&
            u.username.toLowerCase().includes(q))
        .map(u => ({
            id: u.id,
            username: u.username,
            profilePhoto: u.profilePhoto || null
        }));

    res.json(users);
});

// SEND FRIEND REQUEST
app.post("/api/requests", requireLogin, (req, res) => {
    const to = String(req.body.to || "");

    if (!db.users.some(u => u.id === to) || to === req.session.userId) {
        return res.status(400).json({ error: "Invalid user." });
    }

    const existing = db.requests.find(r =>
        (r.from === req.session.userId && r.to === to) ||
        (r.from === to && r.to === req.session.userId)
    );

    if (existing) {
        return res.status(409).json({ error: "Request already exists." });
    }

    db.requests.push({
        id: makeId(),
        from: req.session.userId,
        to,
        status: "pending"
    });

    saveDB();
    res.json({ message: "Friend request sent." });
});

// VIEW FRIEND REQUESTS
app.get("/api/requests", requireLogin, (req, res) => {
    const requests = db.requests
        .filter(r => r.to === req.session.userId && r.status === "pending")
        .map(r => {
            const user = db.users.find(u => u.id === r.from);
            return {
                id: r.id,
                from: r.from,
                username: user ? user.username : "Unknown"
            };
        });

    res.json(requests);
});

// ACCEPT OR REJECT REQUEST
app.post("/api/requests/:id", requireLogin, (req, res) => {
    const request = db.requests.find(r =>
        r.id === req.params.id &&
        r.to === req.session.userId &&
        r.status === "pending"
    );

    if (!request) {
        return res.status(404).json({ error: "Request not found." });
    }

    if (!["accept", "reject"].includes(req.body.action)) {
        return res.status(400).json({ error: "Invalid action." });
    }

    request.status = req.body.action === "accept" ? "accepted" : "rejected";

    saveDB();
    res.json({ message: "Request updated." });
});

// FRIENDS LIST
app.get("/api/friends", requireLogin, (req, res) => {
    const myId = req.session.userId;

    const ids = db.requests
        .filter(r => r.status === "accepted" &&
            (r.from === myId || r.to === myId))
        .map(r => r.from === myId ? r.to : r.from);

    res.json(ids.map(id => {
        const u = db.users.find(x => x.id === id);

        return u ? {
            id: u.id,
            username: u.username,
            profilePhoto: u.profilePhoto || null
        } : null;
    }).filter(Boolean));
});

// PRIVATE CHAT
app.get("/api/messages/:friendId", requireLogin, (req, res) => {
    const me = req.session.userId;
    const friend = req.params.friendId;

    if (!areFriends(me, friend)) {
        return res.status(403).json({ error: "You must be friends to chat." });
    }

    res.json(db.messages.filter(m =>
        (m.from === me && m.to === friend) ||
        (m.from === friend && m.to === me)
    ));
});

app.post("/api/messages/:friendId", requireLogin, (req, res) => {
    const me = req.session.userId;
    const friend = req.params.friendId;
    const message = String(req.body.text || "").trim();

    if (!areFriends(me, friend)) {
        return res.status(403).json({ error: "You must be friends to chat." });
    }

    if (!message || message.length > 2000) {
        return res.status(400).json({ error: "Message must be 1-2000 characters." });
    }

    const item = {
        id: makeId(),
        from: me,
        to: friend,
        text: message,
        time: new Date().toISOString()
    };

    db.messages.push(item);
    saveDB();
    res.json(item);
});

// PART 1 ENDS HERE
// CREATE POST
app.post("/api/posts", requireLogin, upload.single("media"), (req, res) => {
    if (!req.file) {
        return res.status(400).json({ error: "Select one photo or video." });
    }

    const isImage = req.file.mimetype.startsWith("image/");
    const isVideo = req.file.mimetype.startsWith("video/");

    if (!isImage && !isVideo) {
        fs.unlinkSync(req.file.path);
        return res.status(400).json({ error: "Unsupported media." });
    }

    if (isImage && req.file.size > 5 * 1024 * 1024) {
        fs.unlinkSync(req.file.path);
        return res.status(400).json({ error: "Photo limit is 5 MB." });
    }

    const post = {
        id: makeId(),
        userId: req.session.userId,
        caption: String(req.body.caption || "").slice(0, 1000),
        filename: req.file.filename,
        type: isImage ? "image" : "video",
        time: new Date().toISOString()
    };

    db.posts.unshift(post);
    saveDB();

    res.json({ message: "Post created.", post });
});

// VIEW FEED
app.get("/api/posts", requireLogin, (req, res) => {
    const posts = db.posts.map(post => {
        const user = db.users.find(u => u.id === post.userId);

        return {
            ...post,
            username: user ? user.username : "Unknown",
            profilePhoto: user ? user.profilePhoto : null,
            mediaUrl: "/media/" + encodeURIComponent(post.filename),
            likes: db.likes.filter(l => l.postId === post.id).length,
            liked: db.likes.some(l =>
                l.postId === post.id && l.userId === req.session.userId
            ),
            comments: db.comments.filter(c => c.postId === post.id)
        };
    });

    res.json(posts);
});

// LIKE OR UNLIKE POST
app.post("/api/posts/:id/like", requireLogin, (req, res) => {
    const post = db.posts.find(p => p.id === req.params.id);

    if (!post) {
        return res.status(404).json({ error: "Post not found." });
    }

    const existing = db.likes.find(l =>
        l.postId === post.id && l.userId === req.session.userId
    );

    if (existing) {
        db.likes = db.likes.filter(l => l !== existing);
        saveDB();
        return res.json({ message: "Like removed.", liked: false });
    }

    db.likes.push({
        id: makeId(),
        postId: post.id,
        userId: req.session.userId,
        time: new Date().toISOString()
    });

    saveDB();
    res.json({ message: "Post liked.", liked: true });
});

// COMMENT ON POST
app.post("/api/posts/:id/comments", requireLogin, (req, res) => {
    const post = db.posts.find(p => p.id === req.params.id);
    const text = String(req.body.text || "").trim();

    if (!post) {
        return res.status(404).json({ error: "Post not found." });
    }

    if (!text || text.length > 1000) {
        return res.status(400).json({ error: "Comment must be 1-1000 characters." });
    }

    const comment = {
        id: makeId(),
        postId: post.id,
        userId: req.session.userId,
        text,
        time: new Date().toISOString()
    };

    db.comments.push(comment);
    saveDB();

    res.json({ message: "Comment added.", comment });
});

// DELETE OWN POST
app.delete("/api/posts/:id", requireLogin, (req, res) => {
    const post = db.posts.find(p => p.id === req.params.id);

    if (!post) {
        return res.status(404).json({ error: "Post not found." });
    }

    if (post.userId !== req.session.userId) {
        return res.status(403).json({ error: "You cannot delete this post." });
    }

    db.posts = db.posts.filter(p => p.id !== post.id);
    db.likes = db.likes.filter(l => l.postId !== post.id);
    db.comments = db.comments.filter(c => c.postId !== post.id);

    const file = path.join(UPLOAD_DIR, path.basename(post.filename));
    if (fs.existsSync(file)) fs.unlinkSync(file);

    saveDB();
    res.json({ message: "Post deleted." });
});

// CREATE STORY
app.post("/api/stories", requireLogin, upload.single("media"), (req, res) => {
    if (!req.file) {
        return res.status(400).json({ error: "Select a photo or video." });
    }

    if (!req.file.mimetype.startsWith("image/") &&
        !req.file.mimetype.startsWith("video/")) {
        fs.unlinkSync(req.file.path);
        return res.status(400).json({ error: "Unsupported story media." });
    }

    const story = {
        id: makeId(),
        userId: req.session.userId,
        filename: req.file.filename,
        type: req.file.mimetype.startsWith("image/") ? "image" : "video",
        time: new Date().toISOString(),
        expiresAt: Date.now() + 24 * 60 * 60 * 1000,
        views: []
    };

    db.stories.push(story);
    saveDB();

    res.json({ message: "Story created.", story });
});

// VIEW STORIES
app.get("/api/stories", requireLogin, (req, res) => {
    const now = Date.now();

    const activeStories = db.stories.filter(s =>
        new Date(s.expiresAt).getTime() > now
    );

    const result = activeStories.map(story => {
        const user = db.users.find(u => u.id === story.userId);

        if (story.userId !== req.session.userId &&
            !story.views.includes(req.session.userId)) {
            story.views.push(req.session.userId);
        }

        return {
            id: story.id,
            userId: story.userId,
            username: user ? user.username : "Unknown",
            type: story.type,
            mediaUrl: "/media/" + encodeURIComponent(story.filename),
            time: story.time,
            expiresAt: story.expiresAt,
            views: story.userId === req.session.userId
                ? story.views.length
                : undefined
        };
    });

    saveDB();
    res.json(result);
});

// DELETE EXPIRED STORIES
function cleanExpiredStories() {
    const now = Date.now();

    const expired = db.stories.filter(s =>
        new Date(s.expiresAt).getTime() <= now
    );

    for (const story of expired) {
        const file = path.join(UPLOAD_DIR, path.basename(story.filename));
        if (fs.existsSync(file)) fs.unlinkSync(file);
    }

    db.stories = db.stories.filter(s =>
        new Date(s.expiresAt).getTime() > now
    );

    if (expired.length) saveDB();
}

cleanExpiredStories();
setInterval(cleanExpiredStories, 60 * 60 * 1000);

// PART 2 ENDS HERE
// UPDATE PROFILE
app.post("/api/profile", requireLogin, upload.single("photo"), (req, res) => {
    const user = db.users.find(u => u.id === req.session.userId);

    if (!user) {
        if (req.file) fs.unlinkSync(req.file.path);
        return res.status(404).json({ error: "User not found." });
    }

    if (req.body.bio !== undefined) {
        user.bio = String(req.body.bio).slice(0, 300);
    }

    if (req.file) {
        if (!req.file.mimetype.startsWith("image/")) {
            fs.unlinkSync(req.file.path);
            return res.status(400).json({ error: "Profile photo must be an image." });
        }

        if (req.file.size > 5 * 1024 * 1024) {
            fs.unlinkSync(req.file.path);
            return res.status(400).json({ error: "Photo limit is 5 MB." });
        }

        user.profilePhoto = req.file.filename;
    }

    saveDB();

    res.json({
        message: "Profile updated.",
        user: {
            id: user.id,
            username: user.username,
            bio: user.bio,
            profilePhoto: user.profilePhoto
        }
    });
});

// VIEW PROFILE
app.get("/api/profile/:id", requireLogin, (req, res) => {
    const user = db.users.find(u => u.id === req.params.id);

    if (!user) {
        return res.status(404).json({ error: "User not found." });
    }

    res.json({
        id: user.id,
        username: user.username,
        bio: user.bio || "",
        profilePhoto: user.profilePhoto || null,
        posts: db.posts.filter(p => p.userId === user.id).length
    });
});

// VIEW STORY DETAILS
app.get("/api/stories/:id", requireLogin, (req, res) => {
    const story = db.stories.find(s => s.id === req.params.id);

    if (!story || new Date(story.expiresAt).getTime() <= Date.now()) {
        return res.status(404).json({ error: "Story not found or expired." });
    }

    if (!story.views) story.views = [];

    if (story.userId !== req.session.userId &&
        !story.views.includes(req.session.userId)) {
        story.views.push(req.session.userId);
        saveDB();
    }

    const ownStory = story.userId === req.session.userId;

    const reactions = (story.reactions || []).map(r => {
        const user = db.users.find(u => u.id === r.userId);
        return {
            username: user ? user.username : "Unknown",
            emoji: r.emoji
        };
    });

    const viewers = ownStory
        ? story.views.map(id => {
            const user = db.users.find(u => u.id === id);
            return user ? user.username : "Unknown";
        })
        : [];

    res.json({
        id: story.id,
        userId: story.userId,
        mediaUrl: "/media/" + encodeURIComponent(story.filename),
        type: story.type,
        views: story.views.length,
        viewers,
        reactions: ownStory ? reactions : []
    });
});
// STORY REACTIONS
app.post("/api/stories/:id/react", requireLogin, (req, res) => {
    const story = db.stories.find(s => s.id === req.params.id);

    if (!story || new Date(story.expiresAt).getTime() <= Date.now()) {
        return res.status(404).json({ error: "Story not found." });
    }

    const allowed = ["❤️", "😂", "😍", "😢", "🔥", "👍"];

    const emoji = req.body.emoji;

    if (!allowed.includes(emoji)) {
        return res.status(400).json({ error: "Invalid reaction." });
    }

    if (!story.reactions) story.reactions = [];

    const existing = story.reactions.find(
        r => r.userId === req.session.userId
    );

    if (existing) {
        existing.emoji = emoji;
    } else {
        story.reactions.push({
            userId: req.session.userId,
            emoji
        });
    }

    saveDB();

    res.json({ message: "Reaction saved." });
});
// SERVER ERROR HANDLER
app.use((err, req, res, next) => {
    console.error("Server error:", err.message);

    if (req.file && fs.existsSync(req.file.path)) {
        fs.unlinkSync(req.file.path);
    }

    res.status(400).json({
        error: err.message || "Something went wrong."
    });
});

// HOME PAGE
app.get("/", (req, res) => {
    res.sendFile(path.join(__dirname, "index.html"));
});

// SERVER START
app.listen(PORT, "0.0.0.0", () => {
    console.log("Public Chat Server Started!");
    console.log("Port:", PORT);
});
