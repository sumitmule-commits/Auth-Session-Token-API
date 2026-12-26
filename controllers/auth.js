import bcrypt from 'bcryptjs'
import crypto from 'crypto'
import jwt from 'jsonwebtoken'
import User from '../models/users.js'

const ACCESS_TTL = "15m";
const REFRESH_TTL = "1d";
const REFRESH_COOKIE_NAME = "refreshToken";


const SALT_ROUNDS = 10;

//Helpers
//jwt.sign(payload, secret, options)
function signAcessToken(user){                        //like hotel(mongodb) u have key coded 0 on it 
        return jwt.sign(                             // by using it u can acess the u'r room (u'r data in mongo)
            {                                        // tv is the code (token version)
                sub: String(user._id),
                role: user.role,
                tv: user.tokenVersion ?? 0,
            },
            process.env.ACCESS_TOKEN_SECRET,       // secret in .env this is used to access the room
            { expiresIn: ACCESS_TTL }              // defined expiry time above 
        );  
}

function signRefreshtoken(user, {jti, familyId}){  //jti: Stands for JWT ID. Think of this as the unique serial number for this exact refresh token. Every time the user refreshes their token, the new one gets a brand-new jti
    return jwt.sign(                              //familyId: A group ID for one login session (for example, logging in on your laptop creates one family; logging in on your phone creates a different family). Even as the refresh token gets replaced with new jti numbers over time, they all share the same familyId.
        {                                        
        sub: String(user._id),  //sub: String(user._id): Stands for Subject—the standard JWT field for who this token belongs to. String(...) turns MongoDB's ObjectId into plain text.
        jti,
        familyId,
        tv: user.tokenVersion ?? 0,
        },  
        process.env.REFRESH_TOKEN_SECRET,
        { expiresIn: REFRESH_TTL }
    )    
}
// # Why have both jti and familyId?
//It protects against stolen tokens (Refresh Token Rotation).
//  If a hacker steals an old refresh token (jti: 1) and tries to use it
//  after the real user already rotated to jti: 2, the server spots that jti: 1 was already used.
//  It then instantly kills the entire familyId,
//  logging out both the hacker and the user on that device—while leaving the user's other devices (different familyIds) untouched.


function refreshCookieOption(){ //refreshCookieOption() returns the security rules and lifespan settings used when saving the refresh token inside a browser cookie (via res.cookie(...)).
    return{
        httpOnly: true, //• Locks the cookie so browser JavaScript (document.cookie) cannot read or steal it. Only your server can see it when the browser sends it back, which protects against XSS (Cross-Site Scripting) attacks.
        sameSite: "lax", //• Controls when the browser sends the cookie from other websites. "lax" blocks most cross-site requests (protecting against CSRF attacks) while still allowing normal navigation (like clicking a link to your site).
        path: "/auth",
        secure: process.env.NODE_ENV === "production",
        maxAge: 1 * 24 * 60 * 60 * 1000,
    };
}

// signup fxn
export async function signup(req,res) {
    try{
        console.log("BODY:", req.body);
        const username = req.body?.username;
        const password = req.body?.password

        if(typeof req.body.username !== "string" || typeof req.body.password !== "string"){
            return res.status(400).json({error: "username and password required"})
        }

        const existing = await User.findOne({username}).lean()
        if(existing){
            return res.status(409).json({ duplicate: "User already exists"})
        }

        const passwordHash = await bcrypt.hash(password, SALT_ROUNDS)

        // const user = new username({
        //     username,
        //     passwordHash = password        // we prefer to write code below of itcause is read able and take less line of code
        // })

        //  await user.save()

        const user = await User.create({
            username,
            passwordHash,
            role: "user"
        })

        return res.status(200).json({
            status: "success",
            data: {
            id: user._id,
            username: user.username,
            role: user.role
            }
        })

    } 
    catch(err){
        if(err?.code === 11000){                                                    
            return res.status(409).json({error: "user already exists"}) 
        }
            console.error("signup error:", err);
                return res.status(500).json({
                status: "error",
                message: "internal server error"
            })
    }                                                               //	1. Request A runs User.findOne({ username: "alex" }) → returns null (not taken yet).
     //we wrote 2 status of 409 commets to understand that         // 2. Request B arrives 2 milliseconds later while Request A is busy running bcrypt.hash(). Request B also runs User.findOne({ username: "alex" }) → also returns null!
                                                                    // 3. Request A finishes hashing and saves "alex" to MongoDB.
                                                                    //4. Request B finishes hashing and tries to save "alex". Because your schema has unique: true, MongoDB rejects the insert and throws error code 11000 (Duplicate Key Error).
}


// POST auth/login

export async function login(req,res){
    try{
        const username = req.body?.username;
        const password = req.body?.password;

        if(typeof req.body.username !== "string" || typeof req.body.password !== "string"){
            return res.status(400).json({
                status: "error",
                message: "username and password required"
            })
        }
        //const username = rawUsername.trim().toLowerCase();

        const user = await User.findOne({username}).select("+passwordHash")
        if(!user){
            return res.status(401).json({
                status: "error",
                message: "invalid credentials"
            })
        }

        const isMatch = await bcrypt.compare(password, user.passwordHash);
        if(!isMatch){
            return res.status(401).json({
                status: "error",
                message: "invalid credentials"
            })
        }

        const jti = crypto.randomUUID();
        const familyId = crypto.randomUUID();

        const accessToken = signAcessToken(user);
        const refreshToken = signRefreshtoken(user, {jti, familyId})

        res.cookie(REFRESH_COOKIE_NAME, refreshToken, refreshCookieOption());

        return res.status(200).json({
            status: "success",
            accessToken,  //Without it, the frontend never gets the 15-minute key!
            data: {
                id: user._id,
                user: user.username,
                role: user.role,
            }
        })
    } catch(err){
        console.log("login error:",err)
        return res.status(500).json({
            status: "error",
            message: "internal server error",
        })
    }
}


//One Quick Name Clarification

//During this normal 15-minute swap, two different things happen:
//• What DOES change every 15 minutes: A brand-new accessToken (and a new jti if you rotate refresh tokens).
//• What stays the SAME: tokenVersion (tv) stays 0 in MongoDB. tokenVersion only changes when you hit the emergency kill-switch (password reset or "log out all devices").

//Timeline of a User's 1-Day Session

//• 0:00 (Login): User gets accessToken #1 (15m) + refreshToken cookie (1d). Both have tv: 0.
//• 0:15 (First expiry): accessToken #1 expires. The frontend automatically calls /auth/refresh in the background. The server sees the valid 1-day cookie (tv: 0 matches MongoDB 0) and hands back accessToken #2 (another 15m). The user notices nothing.
//• 0:30, 0:45, etc.: This silent swap repeats every 15 minutes all day long.
//• 24:00 (1 Day later): The refreshToken cookie expires. Now /auth/refresh fails, and the user is finally logged out and must enter their password again.
//(Note: This silent swap only happens if you write the /auth/refresh route on your backend and your frontend calls it when it gets a 401 expired-token error.)

