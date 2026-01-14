import ipaddress



def normalize_cidr(ip_input):
    try:
        #Written by AI
        network = ipaddress.ip_network(ip_input, strict=False)
        return str(network)
    
    except ValueError:
        pass 
    
    parts = ip_input.split('.')

    while len(parts) < 4:
        parts.append('0')
    
    for part in parts:
        try:
            octet = int(part)

            if octet <0 or octet > 255:
                return None
                
        except ValueError:
            return None
            
        
    
    original_parts = len(ip_input.split('.'))
    prefix_map = {
        1: 8,
        2: 16,
        3: 24,
        4: 32
    }

    prefix = prefix_map.get(original_parts, 32)

    full_ip = '.'.join(parts)
    print(full_ip)
    

    try:
        network = ipaddress.ip_network(f"{full_ip}/{prefix}", strict = False)
        return str(network)
    except ValueError:
        return None
    
