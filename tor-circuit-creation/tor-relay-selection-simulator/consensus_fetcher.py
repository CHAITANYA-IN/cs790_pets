import os
import requests
import datetime

def fetch_and_extract_latest_consensus(dest_dir="./consensus_data"):
    os.makedirs(dest_dir, exist_ok=True)
    now = datetime.datetime.now(datetime.UTC) - datetime.timedelta(hours=1)
    rounded = now.replace(minute=0, second=0, microsecond=0)

    url = f"https://collector.torproject.org/recent/relay-descriptors/consensuses/{rounded.strftime('%Y-%m-%d-%H-00-00-consensus')}"
    downloaded_file = f"{dest_dir}/consensus.txt"

    response = requests.get(url)
    if response.status_code == 200:
        with open(downloaded_file, "w") as f:
            f.write(response.text)
        print("Consensus file saved successfully.")
    else:
        print("Failed to fetch:", response.status_code)

    return downloaded_file
