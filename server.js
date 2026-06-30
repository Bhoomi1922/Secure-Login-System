const express = require("express");
const session = require("express-session");
const bcrypt = require("bcrypt");
const sqlite3 = require("sqlite3").verbose();

const app = express();

// Middleware
app.use(express.urlencoded({ extended: true }));

app.use(session({
    secret: "mysecretkey",
    resave: false,
    saveUninitialized: false
}));

// Database
const db = new sqlite3.Database("users.db");

// Create table
db.run(`
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT,
    password TEXT
)
`);

// Register Page
app.get("/", (req, res) => {
    res.send(`
        <h2>Register</h2>

        <form method="POST" action="/register">

            <input type="text" name="username" placeholder="Username" required><br><br>

            <input type="password" name="password" placeholder="Password" required><br><br>

            <button type="submit">Register</button>

        </form>

        <br>

        <a href="/login">Login Here</a>
    `);
});
// Login User
app.post("/login", (req, res) => {

    const { username, password } = req.body;

    db.get(
        "SELECT * FROM users WHERE username = ?",
        [username],
        async (err, user) => {

            if (err) {
                return res.send("Error");
            }

            if (!user) {
                return res.send("User not found");
            }

            const match = await bcrypt.compare(password, user.password);

            if (match) {

                req.session.user = username;

                res.redirect("/home");

            } else {

                res.send("Wrong Password");

            }

        }
    );

});

// Login Page
app.get("/login", (req, res) => {
    res.send(`
        <h2>Login</h2>

        <form method="POST" action="/login">

            <input type="text" name="username" placeholder="Username" required><br><br>

            <input type="password" name="password" placeholder="Password" required><br><br>

            <button type="submit">Login</button>

        </form>
    `);
});
// Home Page
app.get("/home", (req, res) => {

    if (req.session.user) {

        res.send(`
            <h2>Welcome ${req.session.user}</h2>

            <a href="/logout">Logout</a>
        `);

    } else {

        res.send("Please Login First");

    }

});
// Logout
app.get("/logout", (req, res) => {

    req.session.destroy();

    res.redirect("/login");

});
// Register User
app.post("/register", async (req, res) => {
console.log("Login button clicked");
    const { username, password } = req.body;

    // Basic Input Validation
    if (!username || !password) {
        return res.send("Please fill all fields.");
    }

    // Hash Password
    const hashedPassword = await bcrypt.hash(password, 10);

    // Save User in SQLite
    db.run(
        "INSERT INTO users (username, password) VALUES (?, ?)",
        [username, hashedPassword],
        (err) => {
            if (err) {
                return res.send("Error while registering.");
            }

            res.send(`
                <h2>Registration Successful!</h2>
                <a href="/login">Go to Login</a>
            `);
        }
    );

});

app.listen(3000, () => {
    console.log("Server Running on http://localhost:3000");
});