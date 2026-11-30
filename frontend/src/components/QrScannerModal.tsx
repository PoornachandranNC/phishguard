"use client";

import { useEffect, useRef, useState } from "react";
import jsQR from "jsqr";

interface Props {
  open: boolean;
  onClose: () => void;
  onDetectedUrl: (url: string) => void;
}

/**
 * U6 — QR Code URL Scanner supporting image upload and live webcam scanning via jsQR.
 */
export default function QrScannerModal({ open, onClose, onDetectedUrl }: Props) {
  const [error, setError] = useState("");
  const [cameraActive, setCameraActive] = useState(false);
  const videoRef = useRef<HTMLVideoElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const rafRef = useRef<number | null>(null);

  const stopCamera = () => {
    if (rafRef.current !== null) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((t) => t.stop());
      streamRef.current = null;
    }
    setCameraActive(false);
  };

  useEffect(() => {
    if (!open) {
      Promise.resolve().then(() => stopCamera());
    }
    return () => stopCamera();
  }, [open]);

  if (!open) return null;

  const handleDecodedPayload = (rawText: string) => {
    const trimmed = rawText.trim();
    if (!trimmed) {
      setError("QR code is empty.");
      return;
    }
    // Extract first URL if QR contains surrounding text, otherwise pass trimmed payload
    const match = trimmed.match(/https?:\/\/[^\s]+/i);
    const extracted = match ? match[0] : trimmed;
    stopCamera();
    onDetectedUrl(extracted);
    onClose();
  };

  const handleImageUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setError("");

    const img = new Image();
    const objectUrl = URL.createObjectURL(file);
    img.onload = () => {
      const canvas = canvasRef.current;
      if (!canvas) {
        URL.revokeObjectURL(objectUrl);
        return;
      }
      canvas.width = img.width;
      canvas.height = img.height;
      const ctx = canvas.getContext("2d");
      if (!ctx) {
        URL.revokeObjectURL(objectUrl);
        setError("Canvas 2D context unavailable.");
        return;
      }
      ctx.drawImage(img, 0, 0);
      const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const code = jsQR(imageData.data, imageData.width, imageData.height);
      URL.revokeObjectURL(objectUrl);
      if (!code) {
        setError("No QR code found in the uploaded image.");
        return;
      }
      handleDecodedPayload(code.data);
    };
    img.onerror = () => {
      URL.revokeObjectURL(objectUrl);
      setError("Could not read uploaded image file.");
    };
    img.src = objectUrl;
  };

  const startCamera = async () => {
    setError("");
    if (!navigator.mediaDevices?.getUserMedia) {
      setError("Camera scanning is not supported in this browser context. Please upload a QR image.");
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: "environment" },
      });
      streamRef.current = stream;
      setCameraActive(true);

      const scanFrame = () => {
        const video = videoRef.current;
        const canvas = canvasRef.current;
        if (video && canvas && video.readyState === video.HAVE_ENOUGH_DATA) {
          canvas.width = video.videoWidth;
          canvas.height = video.videoHeight;
          const ctx = canvas.getContext("2d");
          if (ctx) {
            ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
            const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
            const code = jsQR(imgData.data, imgData.width, imgData.height);
            if (code?.data) {
              handleDecodedPayload(code.data);
              return;
            }
          }
        }
        rafRef.current = requestAnimationFrame(scanFrame);
      };

      setTimeout(() => {
        if (videoRef.current) {
          videoRef.current.srcObject = stream;
          void videoRef.current.play();
        }
        rafRef.current = requestAnimationFrame(scanFrame);
      }, 60);
    } catch {
      setError("Camera permission denied or no camera available. You can still upload a QR image.");
      stopCamera();
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="qr-modal-title"
      className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4"
    >
      <div className="card-clean rounded-xl max-w-md w-full p-5 space-y-4">
        <div className="flex items-center justify-between">
          <h2 id="qr-modal-title" className="text-base font-bold text-white">
            Scan QR Code URL
          </h2>
          <button
            type="button"
            onClick={() => {
              stopCamera();
              onClose();
            }}
            aria-label="Close QR scanner"
            className="text-slate-400 hover:text-white text-sm px-2 py-1 rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
          >
            ✕
          </button>
        </div>

        <p className="text-xs text-slate-400">
          Upload a QR code screenshot or use your device camera to extract and inspect its embedded URL safely before opening it.
        </p>

        <div className="flex flex-col sm:flex-row gap-2.5">
          <label className="flex-1 cursor-pointer text-center text-xs font-semibold px-4 py-2.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white transition-colors">
            Upload QR Image
            <input
              type="file"
              accept="image/*"
              onChange={handleImageUpload}
              className="sr-only"
            />
          </label>
          <button
            type="button"
            onClick={cameraActive ? stopCamera : startCamera}
            className="flex-1 text-xs font-semibold px-4 py-2.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors"
          >
            {cameraActive ? "Stop Camera" : "Use Live Camera"}
          </button>
        </div>

        {cameraActive && (
          <div className="rounded-lg overflow-hidden border border-slate-800 bg-black">
            <video ref={videoRef} className="w-full max-h-60 object-cover" muted playsInline />
          </div>
        )}

        <canvas ref={canvasRef} className="hidden" />

        {error && (
          <p role="alert" className="text-xs text-red-400 bg-red-500/10 border border-red-500/30 rounded-lg p-2.5">
            {error}
          </p>
        )}
      </div>
    </div>
  );
}
