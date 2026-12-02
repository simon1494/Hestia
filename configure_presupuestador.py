"""Register an existing, running deployment without replacing other Hestia targets."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile

from compose_updates import validate_targets


def configure(config_path, project_dir):
    config_path, project_dir = Path(config_path), Path(project_dir).expanduser().resolve()
    for name in ('compose.production.yaml', '.env.production'):
        if not (project_dir/name).is_file():
            raise ValueError(f'Missing deployment file: {name}')
    config = json.loads(config_path.read_text(encoding='utf-8-sig'))
    target = {
        'name':'presupuestador', 'project_name':'presupuestador-production',
        'directory':str(project_dir), 'file':'compose.production.yaml', 'env_file':'.env.production',
        'version_variable':'PRESUPUESTADOR_VERSION', 'compatibility':'presupuestador-schema-0006',
        'services': {
            'backend':'ghcr.io/simon1494/presupuestador-backend:latest',
            'frontend':'ghcr.io/simon1494/presupuestador-frontend:latest',
        },
    }
    projects = config.setdefault('compose_projects',[])
    previous = next((item for item in projects if item.get('name')==target['name']),None)
    if previous is not None:
        if previous != target:
            raise ValueError('A different presupuestador target already exists; review it manually.')
        return False
    projects.append(target)
    validate_targets(projects)
    backup = config_path.with_name(config_path.name+'.'+datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S-%f')+'.bak')
    with backup.open('xb') as stream:
        stream.write(config_path.read_bytes())
    os.chmod(backup,0o600)
    descriptor, temporary = tempfile.mkstemp(prefix='.hestia-config-',dir=config_path.parent)
    try:
        with os.fdopen(descriptor,'w',encoding='utf-8') as stream:
            json.dump(config,stream,indent=2)
            stream.write('\n')
            stream.flush(); os.fsync(stream.fileno())
        os.replace(temporary,config_path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return True


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',default='hestia.json')
    parser.add_argument('--project-dir',required=True)
    args=parser.parse_args()
    changed=configure(args.config,args.project_dir)
    print('Presupuestador registered; existing targets and interval preserved.' if changed else 'Already registered; unchanged.')


if __name__=='__main__':
    main()
