#!/usr/bin/env python3
import xml.etree.ElementTree as ET
import csv

NAMESPACE = '{urn:oasis:names:tc:emergency:cap:1.2}'

def parse_alert(xml_bytes):
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError as e:
        return None
    
    info = root.find(f'{NAMESPACE}info')
    if info is None:
        return None
    
    # Count SAME codes
    same_count = 0
    for geocode in info.findall(f'{NAMESPACE}area/{NAMESPACE}geocode'):
        val_name = geocode.find(f'{NAMESPACE}valueName')
        if val_name is not None and val_name.text == 'SAME':
            same_count += 1
    
    # Count polygon points
    polygon_elem = info.find(f'{NAMESPACE}area/{NAMESPACE}polygon')
    polygon_points = len(polygon_elem.text.split()) if polygon_elem is not None and polygon_elem.text and polygon_elem.text.strip() else 0
    
    # Get identifier for reference
    identifier_elem = root.find(f'{NAMESPACE}identifier')
    identifier = identifier_elem.text if identifier_elem is not None else ''
    
    return {
        'identifier': identifier,
        'same_count': same_count,
        'polygon_points': polygon_points
    }

def main():
    input_file = '/home/shuntia/projects/warn/historical.xml'
    output_file = '/home/shuntia/projects/warn/output.csv'
    
    with open(input_file, 'rb') as f:
        content = f.read()
    
    # Split by NULL byte
    docs = content.split(b'\x00')
    docs = [d for d in docs if d.strip()]
    
    print(f"Found {len(docs)} XML documents")
    
    results = []
    for i, doc in enumerate(docs):
        if i % 100 == 0:
            print(f"Processing {i}/{len(docs)}...")
        parsed = parse_alert(doc)
        if parsed:
            results.append(parsed)
    
    # Write CSV
    with open(output_file, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['identifier', 'same_count', 'polygon_points'])
        for r in results:
            writer.writerow([r['identifier'], r['same_count'], r['polygon_points']])
    
    print(f"Done. Wrote {len(results)} rows to {output_file}")

if __name__ == '__main__':
    main()