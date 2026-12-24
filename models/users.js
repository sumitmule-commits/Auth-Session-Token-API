import mongoose from "mongoose";

const userSchema = new mongoose.Schema({
    username: {
        type: String,
        unique: true
    },
    passwordHash: {
        type: String,
        required: true,
    },
    role: {
        type: String,
        default: "user",
        enum: ["user", "admin"]
    },tokenVersion: {
      type: Number,
      default: 0, // Increment on "log out all devices" to invalidate sessions
    },
  },
  {
    timestamps: true, // Adds createdAt and updatedAt automatically
  }
)

export default mongoose.model("User", userSchema);