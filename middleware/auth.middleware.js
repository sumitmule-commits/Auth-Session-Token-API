import jwt from "jsonwebtoken";

export function requireAuth(req, res, next) {    //authHeader: Reads the Authorization label from the request header, which carries both the login method and the token together as one string: "Bearer eyJhbGci..."
  const authHeader = req.headers.authorization || "";  
  const [scheme, token] = authHeader.split(" ");   //auth header have authentication details in header like bearer jwt standard method to login and with that also have token
        
  if (scheme !== "Bearer" || !token) {
    return res.status(401).json({ error: "missing or invalid authorization header" });
  }

  try {
    const payload = jwt.verify(token, process.env.ACCESS_TOKEN_SECRET);
    req.user = {
      id: payload.sub,
      role: payload.role,
      tokenVersion: payload.tv ?? 0,
    };
    return next();
  } catch {
    return res.status(401).json({ error: "invalid or expired token" });
  }
}

export function requireRole(...allowedRoles) {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ error: "unauthorized" });
    }
    if (!allowedRoles.includes(req.user.role)) {
      return res.status(403).json({ error: "forbidden" });
    }
    return next();
  };
}