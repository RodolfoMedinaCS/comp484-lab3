const express = require("express");
const mysql = require("mysql2");
const bcrypt = require("bcrypt");

const app = express();
const port = 3000;

app.use(express.json());
app.use(express.urlencoded({extended: true}));
app.use(express.static(__dirname));

const session = require("express-session");

app.use(session({
    secret: "HELLO!",
    resave: false,
    saveUninitialized: false
}))

app.get("/", (req, res) => {
    res.sendFile(__dirname + "/login.html");
});

app.get("/test", (req, res) => {
    res.send("Server works!");
});

const db = mysql.createConnection({
    host: process.env.DB_HOST || "localhost",
    user: process.env.DB_USER || "root",
    password: process.env.DB_PASSWORD || "",
    database: process.env.DB_NAME || "lab3"
});

//log in a returning a user 
app.post("/login", (req, res) =>{
    let email = req.body.email;
    let password = req.body.password;

    let sql = "select * from user where username = ?";
    db.query(sql, [email], async (error, results) => {
        if(results.length === 0){
            res.json({success: false, message: "user not found"});
        }else{
            let storedHash = results[0].password;

            let match = await bcrypt.compare(password, storedHash);

            if(match){
                req.session.userEmail = email;
                res.json({success: true});
            }else{
                res.json({success: false, message: "Wrong password"});
            }
        }
    })
})

//sign a new user up 
app.post("/signUp", (req, res) => {
    let email = req.body.email;
    let password = req.body.password;

    let sql = "insert into user (username, password, count) values (?, ?, ?)";
    let userExists = "select * from user where username = ?";

    db.query(userExists, [email], async (error, results) => {
        if(results.length !== 0){
            res.json({success: false, message: "User already exists"});
        }else{
            let hashedPassword = await bcrypt.hash(password, 10);

            db.query(sql,[email, hashedPassword, 1], (error, results) => {
                if(error){
                    res.json({success: false, message: "Could not create account"});
                }else{
                    res.json({success: true, message:"Account created! Please login!"});
                }
            })
        }
    })
})


//retrieve user count from database
app.get("/getCount", (req, res) =>{
    let email = req.session.userEmail;
    if(!email){
        return res.json({success: false, count: 0, error: "not logged in..."});
    }
    let findUser = "select count from user where username = ?";

    db.query(findUser, [email], (error, results) => {
        let currentCount = results[0].count;
        res.json({success: true, count: currentCount});
    })
})

//update new user count
app.post("/increment", (req, res) => {
    let email = req.session.userEmail;

    // guard: if not logged in, don't crash
    if(!email){
        return res.json({success: false, message: "not logged in"});
    }

    let updateCount = "update user set count = count + 1 where username = ?";
    db.query(updateCount, [email], (error, results) => {
        let getNew = "select count from user where username = ?";
        db.query(getNew, [email], (err, results) => {
            if(results.length === 0){
                return res.json({success: false, message: "user not found"});
            }
            res.json({count: results[0].count});
        });
    });
});

app.post("/logout", (req, res) => {
    req.session.destroy();
    res.json({success: true});
})

app.listen(port,() =>{
    console.log("Server running at http://localhost:" + port);
})