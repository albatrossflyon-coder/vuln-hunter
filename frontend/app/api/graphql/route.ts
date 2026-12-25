import { NextRequest, NextResponse } from "next/server";

// Server-side proxy for GraphQL requests to the vuln-hunter backend.
// This route injects the SCAN_API_KEY from environment variables to keep it
// off the browser. SCAN_BOX_PASSWORD gates who can use it, like scan-url.
export async function POST(req: NextRequest) {
  const { query, variables, password } = await req.json();

  const requiredPassword = process.env.SCAN_BOX_PASSWORD;
  if (requiredPassword && password !== requiredPassword) {
    return NextResponse.json({ detail: "Wrong password" }, { status: 401 });
  }

  const backendUrl = process.env.BACKEND_URL || process.env.NEXT_PUBLIC_API_URL || "http://localhost:8001";
  const apiKey = process.env.SCAN_API_KEY;

  try {
    const res = await fetch(`${backendUrl}/graphql`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(apiKey ? { "X-API-Key": apiKey } : {}),
      },
      body: JSON.stringify({ query, variables }),
      signal: AbortSignal.timeout(30000),
    });

    const data = await res.json();
    return NextResponse.json(data, { status: res.status });
  } catch (error) {
    console.error("GraphQL proxy error:", error);
    return NextResponse.json(
      { error: "Failed to fetch GraphQL data", details: error instanceof Error ? error.message : String(error) },
      { status: 500 }
    );
  }
}
