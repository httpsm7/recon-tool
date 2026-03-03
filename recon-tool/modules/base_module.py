"""
Base Module Class - All phases inherit from this
"""

import json
import logging
import time
from abc import ABC, abstractmethod
from pathlib import Path
from datetime import datetime


class BaseModule(ABC):
    """
    Abstract base class for all reconnaissance phases.
    Every phase must inherit from this class and implement execute().
    """

    def __init__(self, config: dict, output_dir: str = "./output", log_dir: str = "./logs"):
        self.config = config
        self.output_dir = Path(output_dir)
        self.log_dir = Path(log_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.log_dir.mkdir(parents=True, exist_ok=True)

        self.phase_number = 0
        self.phase_name = "base"
        self.input_file = None
        self.output_file = None
        self.start_time = None
        self.records_processed = 0

        self.logger = self._setup_logger()

    def _setup_logger(self) -> logging.Logger:
        logger = logging.getLogger(f"phase_{self.phase_number}_{self.phase_name}")
        logger.setLevel(logging.DEBUG)

        if not logger.handlers:
            # File handler
            log_file = self.log_dir / "execution.log"
            fh = logging.FileHandler(log_file)
            fh.setLevel(logging.DEBUG)

            # Console handler
            ch = logging.StreamHandler()
            ch.setLevel(logging.INFO)

            formatter = logging.Formatter(
                '[%(asctime)s] [%(name)s] [%(levelname)s] %(message)s',
                datefmt='%Y-%m-%d %H:%M:%S'
            )
            fh.setFormatter(formatter)
            ch.setFormatter(formatter)

            logger.addHandler(fh)
            logger.addHandler(ch)

        return logger

    def read_input(self, filename: str) -> list:
        """Read lines from input file, strip whitespace, remove empty lines."""
        path = self.output_dir / filename
        if not path.exists():
            # Also check input dir
            path = Path("./input") / filename
        if not path.exists():
            raise FileNotFoundError(f"Input file not found: {filename}")

        with open(path, 'r') as f:
            lines = [line.strip() for line in f.readlines()]
        return [l for l in lines if l and not l.startswith('#')]

    def write_output(self, filename: str, data, mode: str = "text"):
        """Write output to file. Supports text (list) or json (dict/list)."""
        path = self.output_dir / filename
        if mode == "json":
            with open(path, 'w') as f:
                json.dump(data, f, indent=2)
        else:
            with open(path, 'w') as f:
                if isinstance(data, list):
                    f.write('\n'.join(str(item) for item in data))
                else:
                    f.write(str(data))
        self.logger.info(f"Output written to: {path}")

    def get_status(self, status: str = "completed") -> dict:
        """Return standard status object for orchestrator."""
        elapsed = round(time.time() - self.start_time, 2) if self.start_time else 0
        return {
            "phase": self.phase_number,
            "phase_name": self.phase_name,
            "status": status,
            "input_file": str(self.input_file),
            "output_file": str(self.output_file),
            "records_processed": self.records_processed,
            "execution_time": f"{elapsed}s",
            "timestamp": datetime.now().isoformat()
        }

    def run(self) -> dict:
        """Main entry point called by orchestrator."""
        self.start_time = time.time()
        self.logger.info(f"{'='*50}")
        self.logger.info(f"Starting Phase {self.phase_number}: {self.phase_name}")
        self.logger.info(f"{'='*50}")

        try:
            result = self.execute()
            status = self.get_status("completed")
            self.logger.info(f"Phase {self.phase_number} completed in {status['execution_time']}")
            self.logger.info(f"Records processed: {self.records_processed}")
            return status
        except FileNotFoundError as e:
            self.logger.error(f"Input file missing: {e}")
            return self.get_status("failed_missing_input")
        except Exception as e:
            self.logger.error(f"Phase {self.phase_number} failed: {e}", exc_info=True)
            return self.get_status("failed")

    @abstractmethod
    def execute(self):
        """Each phase must implement this method."""
        pass
