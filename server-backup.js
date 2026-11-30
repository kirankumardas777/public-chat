const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const fs = require("fs");
const path = require("path");

const app = express();
const PORT = 3000;

app.use(express.json());

app.use(session({
    secret: process.env.SESSION_SECRET || "change-this-secret",
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        sameSite: "lax",
        secure: false,
        maxAge: 86400000
    }
}));

const DB_FILE = path.join(__dirname, "database.json");

let db = {
    users: [],
    requests: [],
    messages: []
};

if (fs.existsSync(DB_FILE)) {
    db = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
}

function saveDB() {
    fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
}

function auth(req, res, next) {
    if (!req.session.userId) {
        return res.status(401).json({
            error: "Please login first"
        });
    }
    next();
}

// REGISTER
app.post("/register", async (req, res) => {
    const { username, password } = req.body;

    if (!username || !password || password.length < 8) {
        return res.status(400).json({
            error: "Invalid details"
        });
    }

    const name = username.trim().toLowerCase();

    if (!/^[a-z0-9_]{3,20}$/.test(name)) {
        return res.status(400).json({
            error: "Invalid username"
        });
    }

    if (db.users.some(u => u.username === name)) {
        return res.status(409).json({
            error: "Username exists"
        });
    }

    const hashed = await bcrypt.hash(password, 10);

    const user = {
        id: Date.now().toString() + Math.random().toString(36).slice(2),
        username: name,
        password: hashed
    };

    db.users.push(user);
    saveDB();

    res.json({
        message: "Registration successful"
    });
});

// LOGIN
app.post("/login", async (req, res) => {
    const { username, password } = req.body;
    const name = String(username || "").trim().toLowerCase();

    const user = db.users.find(u => u.username === name);

    if (!user || !await bcrypt.compare(password || "", user.password)) {
        return res.status(401).json({
            error: "Invalid login details"
        });
    }

    req.session.userId = user.id;

    res.json({
        message: "Login successful",
        username: user.username
    });
});

// LOGOUT
app.post("/logout", auth, (req, res) => {
    req.session.destroy(() => {
        res.json({ message: "Logged out" });
    });
});

// SEARCH USERS
app.get("/users", auth, (req, res) => {
    const q = String(req.query.q || "").toLowerCase();

    res.json(
        db.users
            .filter(u =>
                u.id !== req.session.userId &&
                u.username.includes(q)
            )
            .map(u => ({
                id: u.id,
                username: u.username
            }))
    );
});

// SEND FRIEND REQUEST
app.post("/requests/:userId", auth, (req, res) => {
    const from = req.session.userId;
    const to = req.params.userId;

    if (from === to) {
        return res.status(400).json({
            error: "Cannot add yourself"
        });
    }

    if (!db.users.some(u => u.id === to)) {
        return res.status(404).json({
            error: "User not found"
        });
    }

    const existing = db.requests.find(r =>
        (r.from === from && r.to === to) ||
        (r.from === to && r.to === from)
    );

    if (existing) {
        return res.status(409).json({
            error: "Request already exists"
        });
    }

    db.requests.push({
        id: Date.now().toString(),
        from,
        to,
        status: "pending"
    });

    saveDB();

    res.json({ message: "Request sent" });
});

// VIEW REQUESTS
app.get("/requests", auth, (req, res) => {
    res.json(
        db.requests
            .filter(r =>
                r.to === req.session.userId &&
                r.status === "pending"
            )
            .map(r => ({
                id: r.id,
                from: r.from,
                username: db.users.find(
                    u => u.id === r.from
                )?.username
            }))
    );
});

// ACCEPT OR REJECT
app.post("/requests/:id/:action", auth, (req, res) => {
    const request = db.requests.find(r =>
        r.id === req.params.id &&
        r.to === req.session.userId &&
        r.status === "pending"
    );

    if (!request) {
        return res.status(404).json({
            error: "Request not found"
        });
    }

    if (!["accept", "reject"].includes(req.params.action)) {
        return res.status(400).json({
            error: "Invalid action"
        });
    }

    request.status =
        req.params.action === "accept"
            ? "accepted"
            : "rejected";

    saveDB();

    res.json({
        message: "Request " + request.status
    });
});

// FRIEND LIST
app.get("/friends", auth, (req, res) => {
    const id = req.session.userId;

    const friends = db.requests
        .filter(r =>
            r.status === "accepted" &&
            (r.from === id || r.to === id)
        )
        .map(r => {
            const friendId =
                r.from === id ? r.to : r.from;

            const user = db.users.find(
                u => u.id === friendId
            );

            return user
                ? { id: user.id, username: user.username }
                : null;
        })
        .filter(Boolean);

    res.json(friends);
});

// CHECK FRIENDSHIP
function areFriends(a, b) {
    return db.requests.some(r =>
        r.status === "accepted" &&
        (
            (r.from === a && r.to === b) ||
            (r.from === b && r.to === a)
        )
    );
}

// GET PRIVATE MESSAGES
app.get("/messages/:userId", auth, (req, res) => {
    const me = req.session.userId;
    const other = req.params.userId;

    if (!areFriends(me, other)) {
        return res.status(403).json({
            error: "Not friends"
        });
    }

    res.json(
        db.messages.filter(m =>
            (m.from === me && m.to === other) ||
            (m.from === other && m.to === me)
        )
    );
});

// SEND PRIVATE MESSAGE
app.post("/messages/:userId", auth, (req, res) => {
    const from = req.session.userId;
    const to = req.params.userId;
    const text = String(req.body.text || "").trim();

    if (!areFriends(from, to)) {
        return res.status(403).json({
            error: "Not friends"
        });
    }

    if (!text || text.length > 2000) {
        return res.status(400).json({
            error: "Invalid message"
        });
    }

    const message = {
        id: Date.now().toString(),
        from,
        to,
        text,
        time: new Date().toISOString()
    };

    db.messages.push(message);
    saveDB();

    res.json({
        message: "Message sent",
        data: message
    });
});

// HOME PAGE
app.get("/", (req, res) => {
    res.sendFile(path.join(__dirname, "index.html"));
});

// START SERVER
app.listen(PORT, "0.0.0.0", () => {
    console.log("Public Chat Server Started!");
    console.log("Port: " + PORT);
});
