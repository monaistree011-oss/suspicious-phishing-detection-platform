"""Download only the PH5 inference assets from the model author's public repositories."""
import os
from pathlib import Path

base = Path(__file__).resolve().parent / 'models' / 'ph5'
os.environ.setdefault('HF_HOME', str(base / '.cache'))
from huggingface_hub import snapshot_download

for name, repository, patterns in [
    ('text', 'xynaxdev/ph5-text-bert', ['model_quantized.onnx', 'tokenizer.json', 'tokenizer_config.json', 'special_tokens_map.json', 'vocab.txt', 'config.json']),
    ('url', 'xynaxdev/ph5-url-distilbert', ['model_quantized.onnx', 'tokenizer.json', 'tokenizer_config.json', 'special_tokens_map.json', 'vocab.txt', 'config.json']),
    ('image', 'xynaxdev/ph5-image-resnet50', ['best_model.pth']),
]:
    print(f'Downloading {name} from {repository}...', flush=True)
    snapshot_download(repo_id=repository, local_dir=base / name, allow_patterns=patterns)
    print(f'{name} download completed.', flush=True)
