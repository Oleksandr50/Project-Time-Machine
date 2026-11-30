"""Read-only USB partition discovery; device names are never persistent IDs."""
import json
import subprocess


def partitions():
    try:
        result=subprocess.run(['lsblk','--json','--bytes','--output','NAME,PATH,TYPE,TRAN,RM,UUID,LABEL,SIZE,FSTYPE,MOUNTPOINTS,RO'],
                              capture_output=True,text=True,timeout=10,check=True)
        data=json.loads(result.stdout)
    except (OSError,ValueError,subprocess.SubprocessError):return []
    found=[]
    def visit(item,usb=False,system=False):
        usb=usb or item.get('tran')=='usb'
        children=item.get('children',[])
        mounts=item.get('mountpoints') or []
        system=system or any(p in ('/','/boot','/boot/efi','/home','/usr','/var','[SWAP]') for p in mounts)
        def has_system(node):
            return any(p in ('/','/boot','/boot/efi','/home','/usr','/var','[SWAP]') for p in node.get('mountpoints') or []) or any(has_system(child) for child in node.get('children',[]))
        system=system or has_system(item)
        if usb and not system and item.get('type')=='part' and item.get('uuid'):
            found.append({key:item.get(key) for key in ('uuid','label','size','fstype','mountpoints','ro','path')})
        for child in children:visit(child,usb,system)
    for item in data.get('blockdevices',[]):visit(item)
    return found
