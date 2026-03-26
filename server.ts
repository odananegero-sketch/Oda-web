import express from "express";
import { createServer as createViteServer } from "vite";
import path from "path";
import { fileURLToPath } from "url";
import admin from "firebase-admin";
import { getFirestore } from "firebase-admin/firestore";
import cookieParser from "cookie-parser";
import firebaseConfig from "./firebase-applet-config.json" with { type: "json" };

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Initialize Firebase Admin
if (!admin.apps.length) {
  admin.initializeApp({
    projectId: firebaseConfig.projectId,
  });
}

const db = getFirestore(firebaseConfig.firestoreDatabaseId);

async function getDecodedClaims(req: express.Request) {
  const sessionCookie = req.cookies.session;
  if (sessionCookie && typeof sessionCookie === 'string' && sessionCookie.length > 0) {
    try {
      return await admin.auth().verifySessionCookie(sessionCookie, true);
    } catch (error) {
      console.warn("Session cookie verification failed, falling back to ID token");
    }
  }

  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith("Bearer ")) {
    const idToken = authHeader.split("Bearer ")[1];
    if (idToken && idToken.length > 0) {
      try {
        return await admin.auth().verifyIdToken(idToken);
      } catch (error) {
        console.error("ID token verification failed:", error);
      }
    }
  }

  throw new Error("Unauthorized");
}

async function startServer() {
  const app = express();
  const PORT = 3000;

  app.use(express.json());
  app.use(cookieParser());

  // API Routes
  app.post("/api/auth/session", async (req, res) => {
    const idToken = req.body.idToken;
    const expiresIn = 60 * 60 * 24 * 5 * 1000; // 5 days

    try {
      const sessionCookie = await admin.auth().createSessionCookie(idToken, { expiresIn });
      const options = { 
        maxAge: expiresIn, 
        httpOnly: true, 
        secure: true, 
        sameSite: 'none' as const // Required for cross-origin iframe
      };
      res.cookie("session", sessionCookie, options);
      res.json({ status: "success" });
    } catch (error) {
      console.error("Session creation error:", error);
      res.status(401).send("UNAUTHORIZED REQUEST!");
    }
  });

  app.post("/api/auth/logout", (req, res) => {
    res.clearCookie("session", {
      httpOnly: true,
      secure: true,
      sameSite: 'none' as const
    });
    res.json({ status: "success" });
  });

  app.get("/api/auth/me", async (req, res) => {
    try {
      const decodedClaims = await getDecodedClaims(req);
      res.json(decodedClaims);
    } catch (error) {
      res.status(401).json({ error: "Unauthorized" });
    }
  });

  // Vite middleware for development
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), "dist");
    app.use(express.static(distPath));
    app.get("*all", (req, res) => {
      res.sendFile(path.join(distPath, "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

startServer();
