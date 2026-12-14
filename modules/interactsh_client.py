import asyncio
import subprocess
import json
import re
import os
from pathlib import Path
from typing import Dict, Optional, List
from datetime import datetime
from utils.logger import setup_logger

logger = setup_logger()


class InteractshClient:
    
    def __init__(self, client_path: str = None):
        self.client_path_input = client_path
        self.candidate_paths = self._resolve_candidates(client_path)
        self.client_path: Optional[str] = self.candidate_paths[0] if self.candidate_paths else None
        self.process: Optional[subprocess.Popen] = None
        self.payload_domain: Optional[str] = None
        self.callbacks: Dict[str, Dict] = {}  # unique_id -> callback_info
        self.monitor_task: Optional[asyncio.Task] = None
        self.running = False

        if not self.candidate_paths:
            raise FileNotFoundError(
                "Interactsh client bulunamadı. "
                "Lütfen `--use-interactsh` ile çalıştırmadan önce "
                "binary'i `PATH`'e ekle veya `--interactsh-path` ile tam path ver."
            )

    def _resolve_candidates(self, client_path: str = None) -> List[str]:
        """
        Verilen client_path'tan veya default arama alanlarından
        (interactsh-client / interactsh-sh varyasyonları) aday binary'leri üret.
        """
        import shutil

        candidate_names = [
            "interactsh-client.exe",
            "interactsh-client",
            "interactsh-sh.exe",
            "interactsh-sh",
            "interactsh.exe",
            "interactsh",
        ]

        resolved: List[str] = []

        def add_if_exists(p: Path):
            try:
                if p.exists() and p.is_file():
                    ap = str(p.absolute())
                    if ap not in resolved:
                        resolved.append(ap)
            except Exception:
                return

        if client_path:
            p = Path(client_path)
            if p.exists():
                if p.is_file():
                    add_if_exists(p)
                elif p.is_dir():
                    for name in candidate_names:
                        add_if_exists(p / name)
            else:
                # Verilen yol doğrudan yoksa, PATH içinde aramayı da dene.
                for name in candidate_names:
                    which_path = shutil.which(name)
                    if which_path:
                        add_if_exists(Path(which_path))

        if not resolved:
            # Calisma dizini aranmaz (binary planting); yalniz --interactsh-path veya PATH.
            # Windows'ta shutil.which cwd'yi de arar; PATH dizinlerini kendimiz tariyoruz.
            cwd = os.path.normcase(os.path.abspath(os.getcwd()))
            for d in os.environ.get("PATH", "").split(os.pathsep):
                if not d or not os.path.isabs(d) or os.path.normcase(os.path.abspath(d)) == cwd:
                    continue
                for name in candidate_names:
                    add_if_exists(Path(d) / name)

        return resolved
    
    async def start(self, server: str = None) -> str:
        if self.running:
            logger.warning("Interactsh client is already running")
            return self.payload_domain
        pattern = r'([a-z0-9]+\.(interact\.sh|oast\.pro|oast\.site|oast\.me|oast\.online))'

        last_error: Optional[str] = None

        # Birden fazla binary adayı dene; domain yakalayabilen çalışsın.
        for candidate in self.candidate_paths:
            self.client_path = candidate
            self.payload_domain = None
            self.running = False

            logger.info(f"Starting Interactsh client candidate: {self.client_path}")
            cmd = [self.client_path]
            if server:
                cmd.extend(["-server", server])

            try:
                self.process = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    stdin=subprocess.PIPE,
                    text=True,
                    bufsize=1,
                )

                self.running = True
                await asyncio.sleep(1)

                if self.process.stdout:
                    for _ in range(25):
                        line = await asyncio.to_thread(
                            self._read_line_timeout,
                            self.process.stdout,
                            0.7
                        )
                        if not line:
                            if self.process.poll() is not None:
                                break
                            continue

                        line = line.strip()
                        logger.debug(f"Interactsh output: {line}")

                        match = re.search(pattern, line, re.IGNORECASE)
                        if match:
                            self.payload_domain = match.group(1)
                            logger.info(f"Interactsh payload domain: {self.payload_domain}")
                            break

                    if not self.payload_domain:
                        await asyncio.sleep(1)
                        if self.process.stdout:
                            collected = []
                            for _ in range(10):
                                chunk_line = await asyncio.to_thread(
                                    self._read_line_timeout,
                                    self.process.stdout,
                                    0.4
                                )
                                if chunk_line:
                                    collected.append(chunk_line.strip())
                            remaining = "\n".join(collected)
                            if remaining:
                                match = re.search(pattern, remaining, re.IGNORECASE)
                                if match:
                                    self.payload_domain = match.group(1)
                                    logger.info(f"Interactsh payload domain (fallback): {self.payload_domain}")

                # Bazı sürümlerde domain bilgisi stderr'e yazılabiliyor.
                if not self.payload_domain and self.process.stderr:
                    for _ in range(20):
                        err_line = await asyncio.to_thread(
                            self._read_line_timeout,
                            self.process.stderr,
                            0.5
                        )
                        if not err_line:
                            if self.process.poll() is not None:
                                break
                            continue

                        err_line = err_line.strip()
                        logger.debug(f"Interactsh stderr: {err_line}")
                        match = re.search(pattern, err_line, re.IGNORECASE)
                        if match:
                            self.payload_domain = match.group(1)
                            logger.info(f"Interactsh payload domain (stderr): {self.payload_domain}")
                            break

                if self.payload_domain:
                    self.monitor_task = asyncio.create_task(self._monitor_callbacks())
                    return self.payload_domain

                # Domain yakalanamadıysa bu adayla devam etmeyip bir sonraki adaya geç.
                last_error = "Could not auto-detect payload domain from client output"
                logger.warning(f"Interactsh candidate failed: {self.client_path}. Trying next.")

            except Exception as e:
                last_error = str(e)
                logger.warning(f"Interactsh candidate failed with error: {self.client_path}: {e}. Trying next.")

            # Process temizliği
            try:
                if self.process:
                    self.process.terminate()
                    try:
                        self.process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        self.process.kill()
            except Exception:
                pass

        # Hiçbiri çalışmadı.
        raise FileNotFoundError(
            "Interactsh client çalıştırılamadı veya payload domain yakalanamadı. "
            f"Son hata: {last_error or 'unknown'}. "
            "Lütfen `--interactsh-path` ile doğru binary'yi tam path olarak ver."
        )
    
    async def _monitor_callbacks(self):
        logger.info("Starting Interactsh callback monitoring")
        
        max_iterations = 10000
        iteration = 0
        
        while self.running and self.process and iteration < max_iterations:
            iteration += 1
            try:
                if not self.process.stdout and not self.process.stderr:
                    await asyncio.sleep(1)
                    continue
                
                if self.process.poll() is not None:
                    logger.warning("Interactsh client process exited")
                    self.running = False
                    break
                
                line = None
                if self.process.stdout:
                    line = await asyncio.to_thread(self._read_line_timeout, self.process.stdout, timeout=0.4)
                if not line and self.process.stderr:
                    line = await asyncio.to_thread(self._read_line_timeout, self.process.stderr, timeout=0.4)
                
                if line:
                    line = line.strip()
                    if line:
                        await self._process_callback_line(line)
                
                await asyncio.sleep(0.1)
            
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.debug(f"Callback monitoring error: {e}")
                await asyncio.sleep(1)
        
        if iteration >= max_iterations:
            logger.warning("Callback monitoring reached max iterations; stopping")
    
    def _read_line_timeout(self, file, timeout: float) -> Optional[str]:
        try:
            import sys
            if sys.platform == 'win32':
                import threading
                import queue
                
                result_queue = queue.Queue()
                
                def read_thread():
                    try:
                        if file and not file.closed:
                            line = file.readline()
                            if line:
                                result_queue.put(line)
                    except:
                        pass
                
                thread = threading.Thread(target=read_thread, daemon=True)
                thread.start()
                thread.join(timeout=timeout)
                
                try:
                    return result_queue.get_nowait()
                except queue.Empty:
                    return None
            else:
                import select
                if select.select([file], [], [], timeout)[0]:
                    return file.readline()
        except Exception as e:
            logger.debug(f"Read timeout error: {e}")
        
        return None
    
    async def _process_callback_line(self, line: str):
        
        try:
            if line.startswith('{') and 'unique-id' in line:
                callback_data = json.loads(line)
                
                unique_id = callback_data.get('unique-id') or callback_data.get('full-id')
                protocol = callback_data.get('protocol', 'unknown')
                
                if unique_id:
                    callback_info = {
                        'unique_id': unique_id,
                        'type': protocol,  # dns, http, https, smtp
                        'timestamp': datetime.now().isoformat(),
                        'raw_data': callback_data,
                        'source': 'interactsh'
                    }
                    
                    self.callbacks[unique_id] = callback_info
                    
                    logger.warning(
                        f"[SSRF DETECTED] Interactsh Callback: {unique_id} - {protocol}"
                    )
        
        except json.JSONDecodeError:
            if 'interact' in line.lower() or 'callback' in line.lower():
                pattern = r'([a-z0-9]{8,})'
                matches = re.findall(pattern, line.lower())
                if matches:
                    unique_id = matches[0]
                    if unique_id not in self.callbacks:
                        callback_info = {
                            'unique_id': unique_id,
                            'type': 'unknown',
                            'timestamp': datetime.now().isoformat(),
                            'raw_data': line,
                            'source': 'interactsh'
                        }
                        self.callbacks[unique_id] = callback_info
                        logger.warning(
                            f"[SSRF DETECTED] Interactsh Callback: {unique_id}"
                        )
    
    async def stop(self):
        logger.info("Stopping Interactsh client...")
        self.running = False
        
        if self.monitor_task:
            self.monitor_task.cancel()
            try:
                await self.monitor_task
            except asyncio.CancelledError:
                pass
        
        if self.process:
            try:
                self.process.terminate()
                try:
                    self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.process.kill()
            except Exception as e:
                logger.warning(f"Error while stopping Interactsh client: {e}")
        
        logger.info("Interactsh client stopped")
    
    def get_payload_domain(self) -> Optional[str]:
        return self.payload_domain
    
    def generate_payload(self, unique_id: str = None) -> str:
        if not self.payload_domain:
            raise ValueError("Payload domain is not available yet. Call start() first.")
        
        if unique_id:
            return f"http://{unique_id}.{self.payload_domain}"
        else:
            return f"http://{self.payload_domain}"
    
    def has_callback(self, unique_id: str) -> bool:
        return unique_id in self.callbacks
    
    def get_callback_info(self, unique_id: str) -> Optional[Dict]:
        return self.callbacks.get(unique_id)
    
    def get_all_callbacks(self) -> Dict[str, Dict]:
        return self.callbacks.copy()
    
    def clear_callbacks(self):
        self.callbacks.clear()

    def normalize_callback(self, payload_id: str, callback_info: Dict) -> Dict:
        raw = callback_info.get("raw_data") or {}
        provider = callback_info.get("provider") or callback_info.get("source") or "interactsh"
        protocol = callback_info.get("type") or raw.get("protocol") or "unknown"
        return {
            "unique_id": payload_id,
            "payload_id": payload_id,
            "session_id": callback_info.get("session_id"),
            "type": protocol,
            "provider": provider,
            "timestamp": callback_info.get("timestamp") or datetime.now().isoformat(),
            "method": raw.get("request", {}).get("method", protocol.upper()),
            "path": raw.get("request", {}).get("path", raw.get("full-id", payload_id)),
            "headers": raw.get("request", {}).get("headers", {}),
            "query_params": raw.get("request", {}).get("query", {}),
            "body": raw.get("request", {}).get("body", ""),
            "remote_addr": raw.get("remote-address"),
        }
