import { Router } from "express";
import { login, signup } from "../controllers/auth.js";
import { requireAuth, requireRole } from "../middleware/auth.middleware.js";

const router = Router();
router.post("/signup", signup);
router.post("/login", login)

router.get("/me", requireAuth, (req, res) => {
  res.json({ status: "success", user: req.user });
});

router.get("/admin-check", requireAuth, requireRole("admin"), (req, res) => {
  res.json({ status: "success", message: "admin access granted" });
});

export default router;