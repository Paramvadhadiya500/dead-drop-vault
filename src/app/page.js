"use client";

import { useState, useEffect } from "react";
import { SessionProvider, useSession, signIn, signOut } from "next-auth/react";

// The new Beast-Mode endpoints you deployed via Serverless
const initiateUrl = "https://6edn5dy5o0.execute-api.ap-south-1.amazonaws.com/v2/initiate";
const completeUrl = "https://6edn5dy5o0.execute-api.ap-south-1.amazonaws.com/v2/complete";
// The standard v2 read endpoint
const readUrl = "https://6edn5dy5o0.execute-api.ap-south-1.amazonaws.com/v2/read";

const dashboardUrl = process.env.NEXT_PUBLIC_API_DASHBOARD_URL;
const apiKeyUrl = process.env.NEXT_PUBLIC_API_KEY_URL;

// --- CRYPTOGRAPHY HELPERS ---
function bufferToBase64(buf) {
  const binstr = Array.prototype.map.call(buf, ch => String.fromCharCode(ch)).join('');
  return btoa(binstr);
}
function base64ToBuffer(base64) {
  const binstr = atob(base64);
  const buf = new Uint8Array(binstr.length);
  Array.prototype.forEach.call(binstr, (ch, i) => { buf[i] = ch.charCodeAt(0); });
  return buf;
}
async function deriveKey(password, salt) {
  const enc = new TextEncoder();
  const keyMaterial = await window.crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits", "deriveKey"]);
  return await window.crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: salt, iterations: 100000, hash: "SHA-256" },
    keyMaterial, { name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]
  );
}

export default function Home() {
  return (
    <SessionProvider>
      <DeadDropApp />
    </SessionProvider>
  );
}

function DeadDropApp() {
  const { data: session } = useSession();

  const [view, setView] = useState("create"); 
  const [dbId, setDbId] = useState(null);
  const [isLoading, setIsLoading] = useState(false);
  const [statusMsg, setStatusMsg] = useState("");
  const [isError, setIsError] = useState(false);

  // Form States
  const [text, setText] = useState("");
  const [file, setFile] = useState(null);
  const [password, setPassword] = useState("");
  const [expireSeconds, setExpireSeconds] = useState("86400");
  const [wantsAlert, setWantsAlert] = useState(false);
  const [maxViews, setMaxViews] = useState("1"); 
  
  // Result States
  const [shareLink, setShareLink] = useState("");
  const [decryptedText, setDecryptedText] = useState("");
  const [downloadInfo, setDownloadInfo] = useState(null);
  const [readMessage, setReadMessage] = useState("");
  
  // Dashboard & API Key States
  const [logs, setLogs] = useState([]);
  const [apiKey, setApiKey] = useState(null);
  const [isGeneratingKey, setIsGeneratingKey] = useState(false);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const id = params.get("id");
    if (id) {
      setDbId(id);
      setView("read");
    }
  }, []);

  const handleStatus = (msg, error = false) => {
    setStatusMsg(msg);
    setIsError(error);
  };

  const handleGenerateApiKey = async () => {
    if (!session) return;
    setIsGeneratingKey(true);
    handleStatus("Generating secure Developer API Key...");
    
    try {
      const response = await fetch(apiKeyUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ userEmail: session.user.email })
      });

      if (!response.ok) throw new Error("Could not generate API Key.");
      const data = await response.json();
      
      setApiKey(data.apiKey);
      handleStatus("API Key generated successfully!");
    } catch (error) {
      handleStatus(error.message, true);
    }
    
    setIsGeneratingKey(false);
  };

  const fetchDashboard = async () => {
    if (!session) return;
    setIsLoading(true);
    handleStatus("Fetching your secure logs...");
    try {
      const res = await fetch(dashboardUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ userEmail: session.user.email })
      });
      if (!res.ok) throw new Error("Could not fetch dashboard.");
      const data = await res.json();
      setLogs(data.logs || []);
      setView("dashboard");
      setStatusMsg("");
    } catch (e) {
      handleStatus(e.message, true);
    }
    setIsLoading(false);
  };

  const handleCreate = async () => {
    if (!text && !file) return handleStatus("Please enter text or select a file.", true);
    if (!password) return handleStatus("Password is required!", true);

    setIsLoading(true);
    handleStatus("Deriving Encryption Key...");

    try {
      const salt = window.crypto.getRandomValues(new Uint8Array(16));
      const iv = window.crypto.getRandomValues(new Uint8Array(12));
      const key = await deriveKey(password, salt);
      const enc = new TextEncoder();

      const metadata = JSON.stringify({ text, fileName: file ? file.name : null, fileType: file ? file.type : null });
      const encryptedMeta = await window.crypto.subtle.encrypt({ name: "AES-GCM", iv: iv }, key, enc.encode(metadata));
      
      const combinedMeta = new Uint8Array(salt.length + iv.length + encryptedMeta.byteLength);
      combinedMeta.set(salt, 0); combinedMeta.set(iv, salt.length); combinedMeta.set(new Uint8Array(encryptedMeta), salt.length + iv.length);
      const finalMetaBlob = bufferToBase64(combinedMeta);

      const CHUNK_SIZE = 15 * 1024 * 1024; // 5MB chunks

      if (file) {
        handleStatus("Encrypting file in browser memory...");
        const fileBuffer = await file.arrayBuffer();
        const encryptedFileBuffer = await window.crypto.subtle.encrypt({ name: "AES-GCM", iv: iv }, key, fileBuffer);

        const totalParts = Math.ceil(encryptedFileBuffer.byteLength / CHUNK_SIZE);
        handleStatus(`Initiating Multipart Upload for ${totalParts} chunks...`);

        // Phase 1: Get Pre-Signed URLs for all chunks
        const initRes = await fetch(initiateUrl, { 
            method: 'POST', 
            headers: { 'Content-Type': 'application/json' }, // 👈 FIXED!
            body: JSON.stringify({ parts: totalParts }) 
        });
        
        if (!initRes.ok) {
            const errData = await initRes.json().catch(() => ({}));
            throw new Error(`AWS Initiate Error: ${errData.error || initRes.statusText}`);
        }
        
        const { secretId, uploadId, presignedUrls } = await initRes.json();

        handleStatus("Uploading chunks in parallel to AWS S3...");
        const uploadPromises = [];

        // Phase 2: Slice the encrypted file and upload chunks simultaneously
        for (let i = 0; i < totalParts; i++) {
            const start = i * CHUNK_SIZE;
            const end = Math.min(start + CHUNK_SIZE, encryptedFileBuffer.byteLength);
            const chunk = encryptedFileBuffer.slice(start, end);
            
            const uploadPromise = fetch(presignedUrls[i], { method: 'PUT', body: chunk })
                .then(res => {
                    const etag = res.headers.get("ETag");
                    if (!etag) throw new Error("CORS error: AWS did not return ETag receipt.");
                    return { PartNumber: i + 1, ETag: etag.replace(/"/g, "") };
                });
            uploadPromises.push(uploadPromise);
        }
        
        const etags = await Promise.all(uploadPromises);

        // Phase 3: Tell AWS to stitch it together
        handleStatus("Stitching file in S3 & saving to Database...");
        const completeRes = await fetch(completeUrl, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' }, // 👈 FIXED!
            body: JSON.stringify({ 
                secretId, 
                uploadId, 
                etags, 
                secretData: finalMetaBlob, 
                hasFile: true, 
                maxViews: parseInt(maxViews), 
                expireSeconds 
            })
        });
        
        if (!completeRes.ok) {
            const errData = await completeRes.json().catch(() => ({}));
            throw new Error(`AWS Complete Error: ${errData.error || completeRes.statusText}`);
        }
        
        const result = await completeRes.json();
        setShareLink(`${window.location.href.split('?')[0].split('#')[0]}?id=${result.id}`);

      } else {
        // Text-only logic
        handleStatus("Uploading encrypted payload to AWS...");
        const completeRes = await fetch(completeUrl, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' }, // 👈 FIXED!
            body: JSON.stringify({ 
                secretData: finalMetaBlob, 
                hasFile: false, 
                maxViews: parseInt(maxViews), 
                expireSeconds 
            })
        });
        
        if (!completeRes.ok) {
            const errData = await completeRes.json().catch(() => ({}));
            throw new Error(`AWS Save Error: ${errData.error || completeRes.statusText}`);
        }
        
        const result = await completeRes.json();
        setShareLink(`${window.location.href.split('?')[0].split('#')[0]}?id=${result.id}`);
      }

      setView("share");
      setIsLoading(false);

    } catch (error) {
      handleStatus(error.message, true);
      setIsLoading(false);
    }
  };

  const handleRead = async () => {
    if (!password) return handleStatus("Password is required!", true);
    setIsLoading(true);
    handleStatus("Fetching Metadata & S3 Pass from AWS...");

    try {
      const response = await fetch(readUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ id: dbId })
      });

      if (response.status === 404) throw new Error("Secret not found or expired.");
      if (response.status === 409) throw new Error("Conflict: Someone else is viewing this at the exact same time.");
      if (!response.ok) throw new Error("AWS Server Error");
      
      const result = await response.json();
      setReadMessage(result.message); 

      handleStatus("Decrypting Metadata...");
      const combined = base64ToBuffer(result.secretData);
      const salt = combined.slice(0, 16);
      const iv = combined.slice(16, 28);
      const encryptedMeta = combined.slice(28);

      const key = await deriveKey(password, salt);
      const decryptedMetaBuffer = await window.crypto.subtle.decrypt({ name: "AES-GCM", iv: iv }, key, encryptedMeta);
      
      const dec = new TextDecoder();
      const metadata = JSON.parse(dec.decode(decryptedMetaBuffer));

      setDecryptedText(metadata.text || "No text message provided.");

      if (result.downloadUrl && metadata.fileName) {
        handleStatus("Downloading encrypted file from S3...");
        const fileRes = await fetch(result.downloadUrl);
        if (!fileRes.ok) throw new Error("Could not download file from S3.");
        const encryptedFileBuffer = await fileRes.arrayBuffer();

        handleStatus("Decrypting file locally...");
        const decryptedFileBuffer = await window.crypto.subtle.decrypt({ name: "AES-GCM", iv: iv }, key, encryptedFileBuffer);
        
        const blob = new Blob([decryptedFileBuffer], { type: metadata.fileType || "application/octet-stream" });
        setDownloadInfo({ url: URL.createObjectURL(blob), name: metadata.fileName });
      }

      setView("decrypted");
      setIsLoading(false);

    } catch (error) {
      handleStatus(error.message || "Wrong Password, Rate Limited, or Destroyed.", true);
      setIsLoading(false);
    }
  };

  return (
    <main className="min-h-screen bg-slate-950 flex flex-col items-center justify-center p-4 font-mono text-slate-200">
      <div className="bg-slate-900 p-8 rounded-lg shadow-2xl w-full max-w-2xl border border-slate-800 glow">
        
        {/* HEADER & AUTHENTICATION */}
        <div className="flex justify-between items-start mb-8 border-b border-slate-800 pb-4">
          <div>
            <h1 className="text-3xl font-bold text-emerald-500 mb-1">🛡️ Dead Drop Pro</h1>
            <p className="text-slate-500 text-sm">SaaS Edition • E2E Encrypted</p>
          </div>
          <div className="text-right">
            {session ? (
              <div>
                <p className="text-emerald-400 text-xs mb-2">Logged in as {session.user.name}</p>
                <div className="space-x-2">
                  <button onClick={() => { setView("create"); setStatusMsg(""); }} className="bg-slate-800 hover:bg-slate-700 text-white py-1 px-3 rounded text-xs border border-slate-700">New</button>
                  <button onClick={fetchDashboard} className="bg-emerald-800 hover:bg-emerald-700 text-white py-1 px-3 rounded text-xs border border-emerald-700">Dashboard</button>
                  <button onClick={() => signOut()} className="text-rose-400 hover:text-rose-300 text-xs ml-2">Sign Out</button>
                </div>
              </div>
            ) : (
              <button onClick={() => signIn("github")} className="bg-slate-800 hover:bg-slate-700 text-white py-2 px-4 rounded text-sm border border-slate-700 transition-colors">
                Sign In with GitHub
              </button>
            )}
          </div>
        </div>

        {/* --- VIEW: CREATE --- */}
        {view === "create" && (
          <div className="space-y-4">
            {!session && <p className="text-xs text-amber-500 text-center mb-4">You are creating an Anonymous Secret. Sign in to track links.</p>}
            
            <textarea value={text} onChange={(e) => setText(e.target.value)} placeholder="Secret Message..." className="w-full h-20 bg-slate-950 border border-slate-700 rounded p-3 focus:outline-none focus:border-emerald-500" />
            <input type="file" onChange={(e) => setFile(e.target.files[0])} className="w-full bg-slate-950 border border-slate-700 rounded p-2 text-slate-400 focus:outline-none" />
            
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div>
                <label className="block mb-2 text-sm text-emerald-400">Unlock Password:</label>
                <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} className="w-full bg-slate-950 border border-slate-700 rounded p-3 focus:outline-none focus:border-emerald-500" placeholder="Required" />
              </div>
              <div>
                <label className="block mb-2 text-sm text-emerald-400">Self-Destruct Timer:</label>
                <select value={expireSeconds} onChange={(e) => setExpireSeconds(e.target.value)} className="w-full bg-slate-950 border border-slate-700 rounded p-3 focus:outline-none focus:border-emerald-500">
                  <option value="3600">1 Hour</option>
                  <option value="86400">24 Hours</option>
                </select>
              </div>
              <div>
                <label className="block mb-2 text-sm text-emerald-400">Burn After (Views):</label>
                <input 
                  type="number" 
                  min="-1"
                  value={maxViews} 
                  onChange={(e) => setMaxViews(e.target.value)} 
                  className="w-full bg-slate-950 border border-slate-700 rounded p-3 focus:outline-none focus:border-emerald-500" 
                  placeholder="e.g. 3 (-1 for Unlimited)"
                />
                <p className="text-xs text-slate-500 mt-1">Type -1 for unlimited views.</p>
              </div>
            </div>

            <div className="flex items-center pt-2">
              <input type="checkbox" id="audit" checked={wantsAlert} onChange={(e) => setWantsAlert(e.target.checked)} className="w-4 h-4 text-emerald-600 bg-slate-950 border-slate-700 rounded" />
              <label htmlFor="audit" className="ml-2 text-sm text-emerald-400">Send Audit Alert upon destruction</label>
            </div>

            <button onClick={handleCreate} disabled={isLoading} className="w-full mt-4 bg-emerald-700 hover:bg-emerald-600 disabled:bg-slate-700 text-white font-bold py-3 px-4 rounded transition-colors">
              {isLoading ? "Encrypting..." : "Lock & Upload"}
            </button>
            {statusMsg && <p className={`text-sm mt-3 text-center ${isError ? 'text-rose-500' : 'text-emerald-400'}`}>{statusMsg}</p>}
          </div>
        )}

        {/* --- VIEW: DASHBOARD --- */}
        {view === "dashboard" && (
          <div>
            <h2 className="text-xl text-emerald-500 mb-4">📊 Your Tracking Dashboard</h2>
            
            <div className="mb-8 p-4 bg-slate-950 border border-emerald-900 rounded">
              <h3 className="text-emerald-400 font-bold mb-2">🔑 Developer API Key</h3>
              <p className="text-xs text-slate-400 mb-4">Use this key to interact with the Dead Drop API via the CLI. Keep it secret.</p>
              
              {apiKey ? (
                <div className="flex items-center space-x-2">
                  <code className="bg-slate-900 border border-slate-800 p-2 rounded text-emerald-300 text-sm flex-1 overflow-x-auto">{apiKey}</code>
                  <button onClick={() => { navigator.clipboard.writeText(apiKey); alert("Copied!"); }} className="bg-slate-700 hover:bg-slate-600 text-white text-xs py-2 px-3 rounded">Copy</button>
                </div>
              ) : (
                <button onClick={handleGenerateApiKey} disabled={isGeneratingKey} className="bg-emerald-800 hover:bg-emerald-700 text-white text-xs py-2 px-4 rounded transition-colors">
                  {isGeneratingKey ? "Generating..." : "Generate New API Key"}
                </button>
              )}
            </div>

            {isLoading && !isGeneratingKey ? <p className="text-slate-400 text-center">Loading logs...</p> : logs.length === 0 ? (
              <p className="text-slate-400 text-center py-8 border-t border-slate-800">No tracked secrets found.</p>
            ) : (
              <div className="overflow-x-auto border-t border-slate-800 pt-4">
                <table className="w-full text-left text-sm text-slate-300">
                  <thead>
                    <tr className="border-b border-slate-700 text-emerald-400">
                      <th className="pb-2 font-normal">Link ID</th>
                      <th className="pb-2 font-normal">Status</th>
                      <th className="pb-2 font-normal">Created</th>
                    </tr>
                  </thead>
                  <tbody>
                    {logs.map(log => (
                      <tr key={log.secretId} className="border-b border-slate-800 hover:bg-slate-800/50">
                        <td className="py-3 text-xs text-slate-400 truncate max-w-[120px]" title={log.secretId}>{log.secretId}</td>
                        <td className="py-3">{log.status}</td>
                        <td className="py-3 text-xs">{new Date(log.createdAt).toLocaleString()}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {statusMsg && <p className={`text-sm mt-3 text-center ${isError ? 'text-rose-500' : 'text-emerald-400'}`}>{statusMsg}</p>}
          </div>
        )}

        {/* --- VIEW: SHARE --- */}
        {view === "share" && (
          <div className="text-center space-y-6 mt-6">
            <h2 className="text-xl text-emerald-500">✅ Link Generated!</h2>
            <div className="bg-slate-950 p-3 rounded border border-emerald-900 break-all text-emerald-300 text-sm">{shareLink}</div>
            <p className="text-sm text-slate-400">Share password separately.</p>
            <div className="space-x-4">
              <button onClick={() => { navigator.clipboard.writeText(shareLink); alert("Copied!"); }} className="bg-slate-700 hover:bg-slate-600 text-white font-bold py-2 px-4 rounded">Copy Link</button>
              <button onClick={() => { setView("create"); setStatusMsg(""); }} className="bg-slate-800 border border-slate-700 hover:bg-slate-700 text-white py-2 px-4 rounded">Back to Home</button>
            </div>
          </div>
        )}

        {/* --- VIEW: READ --- */}
        {view === "read" && (
          <div className="text-center space-y-4">
            <h2 className="text-xl text-rose-500">🚨 Payload Found</h2>
            <p className="text-sm text-slate-400">Enter password to decrypt the record.</p>
            <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} className="w-full bg-slate-950 border border-rose-900 rounded p-3 text-center focus:outline-none" placeholder="Password" />
            <button onClick={handleRead} disabled={isLoading} className="w-full bg-rose-700 hover:bg-rose-600 disabled:bg-slate-700 text-white font-bold py-3 px-4 rounded">{isLoading ? "Decrypting..." : "Decrypt Record"}</button>
            {statusMsg && <p className={`text-sm mt-3 text-center ${isError ? 'text-rose-500' : 'text-emerald-400'}`}>{statusMsg}</p>}
          </div>
        )}

        {/* --- VIEW: DECRYPTED RESULT --- */}
        {view === "decrypted" && (
          <div className="space-y-4">
            <label className="block text-sm text-emerald-400">Decrypted Message:</label>
            <textarea value={decryptedText} readOnly className="w-full h-20 bg-slate-950 border border-emerald-700 rounded p-3" />
            {downloadInfo && (
              <div className="text-center bg-slate-800 p-4 rounded border border-emerald-700">
                <a href={downloadInfo.url} download={downloadInfo.name} className="inline-block bg-emerald-600 hover:bg-emerald-500 text-white font-bold py-2 px-4 rounded">Download File</a>
              </div>
            )}
            
            <p className="text-sm text-amber-500 mt-4 text-center font-bold">
              {readMessage || "Data securely processed by AWS."}
            </p>
          </div>
        )}

      </div>
    </main>
  );
}