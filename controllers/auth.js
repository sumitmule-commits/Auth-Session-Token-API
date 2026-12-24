import bcrypt from 'bcryptjs'
import User from '../models/users.js'

const SALT_ROUNDS = 10;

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
        //     passwordHash = password               we pefer code below of itcause is read able and take less line of code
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


// POST auth.login

export async function login(req,res){
    try{
        const username = req.body?.username;
        const password = req.body?.password;

        if(typeof req.body.username !== "string" || typeof req.body.password !== "string"){
            return res.status(409).json({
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

        return res.status(200).json({
            status: "success",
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

