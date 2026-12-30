
import pandas as pd

# Load dataset
df = pd.read_csv("instagram_data.csv")

print("Original Dataset Shape:", df.shape)

# Remove duplicate records
df = df.drop_duplicates()

# Select numerical features
features = [
    "username_length",
    "bio_length",
    "full_name_len",
    "has_anonymous_profile_picture",
    "following_count",
    "follower_count",
    "is_private",
    "media_count",
    "following_tag_count",
    "ext_url_present"
]

target = "fake"

# Convert selected columns to numeric
for col in features + [target]:
    df[col] = pd.to_numeric(df[col], errors="coerce")

# Remove missing values
df = df.dropna(subset=features + [target])

# Keep valid target labels
df = df[df[target].isin([0, 1])]

# Save processed dataset
df[features + [target]].to_csv(
    "processed_instagram_data.csv",
    index=False
)

print("Processed Dataset Shape:", df.shape)
print("\nMissing Values:")
print(df[features + [target]].isnull().sum())

print("\nTarget Distribution:")
print(df[target].value_counts())

print("\nPreprocessing Completed Successfully!")
