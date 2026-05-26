// server.js

const express = require("express");
const mongoose = require("mongoose");
const bcrypt = require("bcrypt");
const session = require("express-session");

const app = express();

// ===== DATABASE CONNECTION =====
mongoose.connect("mongodb://127.0.0.1:27017/securelogin")
.then(() => console.log("MongoDB Connected"))
.catch((err) => console.log(err));

// ===== USER MODEL =====
const UserSchema = new mongoose.Schema({
  email: String,
  password: String
});

const User = mongoose.model("User", UserSchema);

// ===== MIDDLEWARE =====
app.use(express.urlencoded({ extended: true }));

app.use(
  session({
    secret: "secretkey",
    resave: false,
    saveUninitialized: false
  })
);

// ===== AUTH CHECK =====
function isAuthenticated(req, res, next) {
  if (req.session.userId) {
    return next();
  }

  res.redirect("/login");
}

// ===== HOME =====
app.get("/", (req, res) => {
  res.redirect("/login");
});

// ===== REGISTER PAGE =====
app.get("/register", (req, res) => {
  res.send(`
    <html>
    <head>
      <title>Register</title>
      <style>
        body{
          font-family:Arial;
          background:#f4f4f4;
        }

        .box{
          width:300px;
          margin:100px auto;
          background:white;
          padding:20px;
          border-radius:10px;
          text-align:center;
        }

        input{
          width:90%;
          padding:10px;
          margin:10px 0;
        }

        button{
          padding:10px 20px;
          background:black;
          color:white;
          border:none;
          cursor:pointer;
        }

        a{
          display:block;
          margin-top:10px;
        }
      </style>
    </head>

    <body>

      <div class="box">
        <h2>Register</h2>

        <form method="POST" action="/register">

          <input 
            type="email" 
            name="email" 
            placeholder="Email" 
            required
          >

          <input 
            type="password" 
            name="password" 
            placeholder="Password" 
            required
          >

          <button type="submit">
            Register
          </button>

        </form>

        <a href="/login">
          Already have account?
        </a>

      </div>

    </body>
    </html>
  `);
});

// ===== REGISTER USER =====
app.post("/register", async (req, res) => {

  const { email, password } = req.body;

  if (!email || !password) {
    return res.send("All fields required");
  }

  const existingUser = await User.findOne({ email });

  if (existingUser) {
    return res.send("User already exists");
  }

  const hashedPassword = await bcrypt.hash(password, 10);

  const user = new User({
    email,
    password: hashedPassword
  });

  await user.save();

  res.redirect("/login");
});

// ===== LOGIN PAGE =====
app.get("/login", (req, res) => {
  res.send(`
    <html>
    <head>
      <title>Login</title>

      <style>

        body{
          font-family:Arial;
          background:#f4f4f4;
        }

        .box{
          width:300px;
          margin:100px auto;
          background:white;
          padding:20px;
          border-radius:10px;
          text-align:center;
        }

        input{
          width:90%;
          padding:10px;
          margin:10px 0;
        }

        button{
          padding:10px 20px;
          background:black;
          color:white;
          border:none;
          cursor:pointer;
        }

        a{
          display:block;
          margin-top:10px;
        }

      </style>

    </head>

    <body>

      <div class="box">

        <h2>Login</h2>

        <form method="POST" action="/login">

          <input 
            type="email" 
            name="email" 
            placeholder="Email" 
            required
          >

          <input 
            type="password" 
            name="password" 
            placeholder="Password" 
            required
          >

          <button type="submit">
            Login
          </button>

        </form>

        <a href="/register">
          Create account
        </a>

      </div>

    </body>
    </html>
  `);
});

// ===== LOGIN USER =====
app.post("/login", async (req, res) => {

  const { email, password } = req.body;

  const user = await User.findOne({ email });

  if (!user) {
    return res.send("Invalid Email");
  }

  const match = await bcrypt.compare(
    password,
    user.password
  );

  if (!match) {
    return res.send("Invalid Password");
  }

  req.session.userId = user._id;

  res.redirect("/dashboard");
});

// ===== DASHBOARD =====
app.get("/dashboard", isAuthenticated, (req, res) => {

  res.send(`
    <html>

    <head>

      <title>Dashboard</title>

      <style>

        body{
          font-family:Arial;
          background:#f4f4f4;
        }

        .box{
          width:300px;
          margin:100px auto;
          background:white;
          padding:20px;
          border-radius:10px;
          text-align:center;
        }

        button{
          padding:10px 20px;
          background:black;
          color:white;
          border:none;
          cursor:pointer;
        }

      </style>

    </head>

    <body>

      <div class="box">

        <h1>
          Welcome User 🎉
        </h1>

        <a href="/logout">

          <button>
            Logout
          </button>

        </a>

      </div>

    </body>

    </html>
  `);

});

// ===== LOGOUT =====
app.get("/logout", (req, res) => {

  req.session.destroy(() => {
    res.redirect("/login");
  });

});

// ===== START SERVER =====
app.listen(3000, () => {
  console.log("Server running on port 3000");
});
