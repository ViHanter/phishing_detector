from fastapi import FastAPI, UploadFile, File
from dataclasses import asdict
from core.pipeline import analyze_object

app = FastAPI(title="Phishing Intelligence API")

@app.post("/analyze")
async def analyze_file(file: UploadFile = File(...)):
    data = await file.read()
    result = analyze_object(data, file.filename)
    return asdict(result)

@app.get("/health")
def health():
    return {"status": "ok", "version": "0.1"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)