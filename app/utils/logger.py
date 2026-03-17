import logging
import os
from app.config.settings import LOG_DIR

if not os.path.exists(LOG_DIR):
    os.makedirs(LOG_DIR)

# Configure the root logger
def setup_logger(name="nids_logger", log_file="system.log", level=logging.INFO):
    logger = logging.getLogger(name)
    logger.setLevel(level)
    
    # Avoid duplicate handlers if setup_logger is called multiple times
    if not logger.handlers:
        file_handler = logging.FileHandler(os.path.join(LOG_DIR, log_file))
        console_handler = logging.StreamHandler()
        
        formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
        file_handler.setFormatter(formatter)
        console_handler.setFormatter(formatter)
        
        logger.addHandler(file_handler)
        logger.addHandler(console_handler)
        
    return logger

app_logger = setup_logger()
error_logger = setup_logger(name="error_logger", log_file="error.log", level=logging.ERROR)
