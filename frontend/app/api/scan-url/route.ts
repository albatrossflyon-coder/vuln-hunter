import { NextRequest, NextResponse } from "next/server";

const SCAN_LIMIT_MS = 10 * 60 * 1000;

// Server-side proxy so the real backend key (SCAN_API_KEY) never ships to
// the browser. SCAN_BOX_PASSWORD gates who can use it -- unset locally on
// purpose, so local dev stays frictionless; only the hosted deploy sets it.
export async function POST(req: NextRequest) {
  const { url, password } = await req.json();

  const requiredPassword = process.env.SCAN_BOX_PASSWORD;
  if (requiredPassword && password !== requiredPassword) {
    return NextResponse.json({ detail: "Wrong password" }, { status: 401 });
  }

  const backendUrl = process.env.BACKEND_URL || process.env.NEXT_PUBLIC_API_URL || "http://localhost:8001";
  const apiKey = process.env.SCAN_API_KEY;

  let res: Response;
  try {
    res = await fetch(`${backendUrl}/scan/url`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(apiKey ? { "X-API-Key": apiKey } : {}),
      },
      body: JSON.stringify({ url }),
      // The backend answers when the whole scan is done, and the clone alone may take 2 minutes.
      signal: AbortSignal.timeout(SCAN_LIMIT_MS),
    });
  } catch (error) {
    console.error("scan proxy error:", error);
    return NextResponse.json({ detail: "The scan took too long or the scanner did not answer" }, { status: 504 });
  }
  const data = await res.json();
  return NextResponse.json(data, { status: res.status });
}
