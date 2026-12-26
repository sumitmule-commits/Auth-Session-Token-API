import express from 'express'
const app = express();
import dotenv from 'dotenv';
import cookieParser from 'cookie-parser';
import cors from 'cors'
import mongoose from 'mongoose';
import authRoutes from "./routes/auth.routes.js";
import User from './models/users.js';


dotenv.config()



main().catch(err => console.log(err));

async function main() {
  await mongoose.connect(process.env.ID_PASS)
  console.log("connected to database")

  // use `await mongoose.connect('mongodb://user:password@127.0.0.1:27017/test');` if your database has auth enabled
}

const port  = 8080;
app.use(cors()); // Allows your HTML frontend to talk to this server
app.use(express.json()); // Needed later to read JSON sent from your forms
app.use(cookieParser());

app.get('/',(req,res) => {
    res.json({
        status:'success',
        message:'server is listing'
    })
})

app.use("/auth", authRoutes)

app.listen(port, () =>{
    console.log("port is listning on 8080")
})

