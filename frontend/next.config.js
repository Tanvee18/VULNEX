/** @type {import('next').NextConfig} */
const nextConfig = {
  async headers() {
    // Read backend URL from env at build time; fallback to default
    const apiUrl = process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8100";
    const apiOrigin = new URL(apiUrl).origin; // e.g. "http://127.0.0.1:8000"

    // In production, do NOT include 'unsafe-eval' (required for React dev only)
    const isProd = process.env.NODE_ENV === "production";
    const scriptSrc = isProd
      ? "script-src 'self' 'unsafe-inline'" // Next.js still needs unsafe-inline for inline scripts
      : "script-src 'self' 'unsafe-inline' 'unsafe-eval'"; // dev: allow eval for hot reload

    return [
      {
        source: "/:path*",
        headers: [
          // Content Security Policy
          {
            key: "Content-Security-Policy",
            value: [
              "default-src 'self'",
              scriptSrc,
              "style-src 'self' 'unsafe-inline'", // Tailwind requires unsafe-inline
              "img-src 'self' data: blob:",
              "font-src 'self' data:",
              `connect-src 'self' ${apiOrigin}`, // Allow API calls to backend
              "frame-ancestors 'none'",
              "base-uri 'self'",
              "form-action 'self'",
              "object-src 'none'",
            ].join("; "),
          },
          // X-Content-Type-Options
          {
            key: "X-Content-Type-Options",
            value: "nosniff",
          },
          // Referrer-Policy
          {
            key: "Referrer-Policy",
            value: "strict-origin-when-cross-origin",
          },
          // X-Frame-Options
          {
            key: "X-Frame-Options",
            value: "DENY",
          },
          // Permissions-Policy
          {
            key: "Permissions-Policy",
            value: [
              "accelerometer=()",
              "camera=()",
              "geolocation=()",
              "gyroscope=()",
              "magnetometer=()",
              "microphone=()",
              "payment=()",
              "usb=()",
            ].join(", "),
          },
        ],
      },
    ];
  },
};

export default nextConfig;
