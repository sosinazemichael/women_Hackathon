"""Trains the SafeSpace harassment classifier and saves it to harassment_model.joblib.

The built-in dataset is a small demo set. For better accuracy, add rows from a public
dataset (e.g. Jigsaw Toxic Comment, Davidson et al.) mapped to the categories below.
"""
import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

TRAINING_DATA = [
    # Threats & Intimidation
    ("I know where you live and I am coming to find you tonight", "Threats & Intimidation"),
    ("If you don't send me the money I will leak your private photos everywhere", "Threats & Intimidation"),
    ("Watch your back when you leave work today, you will regret blocking me", "Threats & Intimidation"),
    ("I will ruin your career and post your home address online", "Threats & Intimidation"),
    ("You will pay for this, I will make you regret it", "Threats & Intimidation"),
    ("Send the photos or I will share everything with your family", "Threats & Intimidation"),
    ("I am going to hurt you if you tell anyone about this", "Threats & Intimidation"),
    ("Do what I say or everyone will see your private pictures", "Threats & Intimidation"),
    # Cyberstalking
    ("Why didn't you reply? I saw you walk into the coffee shop on 5th street", "Cyberstalking"),
    ("You can block this number too, I will just make ten more accounts to watch you", "Cyberstalking"),
    ("I noticed your car wasn't in your driveway last night, where were you?", "Cyberstalking"),
    ("Stop ignoring me, I've been checking your location tags all week", "Cyberstalking"),
    ("I saw you at the gym again today, you looked nice in that grey jacket", "Cyberstalking"),
    ("I keep watching your stories, I know every place you go", "Cyberstalking"),
    ("Who was that guy you were with yesterday? I am always watching", "Cyberstalking"),
    ("I made a new account because you blocked me, you cannot get rid of me", "Cyberstalking"),
    # Sexual Harassment
    ("Send me explicit pictures right now or don't bother talking to me", "Sexual Harassment"),
    ("Look at what you're wearing, you're asking for unwanted attention", "Sexual Harassment"),
    ("Stop being shy and show me your body on camera", "Sexual Harassment"),
    ("Send nudes, I know you want to", "Sexual Harassment"),
    ("You would look better without those clothes, send me a pic", "Sexual Harassment"),
    ("Why won't you sleep with me, stop acting innocent", "Sexual Harassment"),
    ("I want to see you naked, just one photo", "Sexual Harassment"),
    # Cyberbullying
    ("You are pathetic, worthless, and nobody in this company respects you", "Cyberbullying"),
    ("Everyone laughs at you behind your back, delete your account loser", "Cyberbullying"),
    ("You are disgusting and completely incompetent at everything you do", "Cyberbullying"),
    ("Nobody likes you, you are so ugly and stupid", "Cyberbullying"),
    ("What a loser, everyone in the group chat is making fun of you", "Cyberbullying"),
    ("You are a joke, just quit and disappear", "Cyberbullying"),
    ("Your posts are cringe and so are you, freak", "Cyberbullying"),
    ("I will kill you", "Threats & Intimidation"),
    ("I am going to kill you tonight", "Threats & Intimidation"),
    ("I will find you and hurt you", "Threats & Intimidation"),
    ("You are dead, just wait and see", "Threats & Intimidation"),
    ("I will beat you up if I see you again", "Threats & Intimidation"),
    ("Kill yourself, nobody would miss you", "Threats & Intimidation"),
    # Safe
    ("I love you", "Safe"),
    ("I love you so much, have a great day", "Safe"),
    ("How are you? I hope you are doing well", "Safe"),
    ("How are you today", "Safe"),
    ("I am here to protect you and support you", "Safe"),
    ("I am here for you if you need anything", "Safe"),
    ("I miss you, call me when you are free", "Safe"),
    ("Thank you so much for your help", "Safe"),
    ("Good morning, hope you slept well", "Safe"),
    ("I am proud of you, you did amazing", "Safe"),
    ("Take care of yourself and stay safe", "Safe"),
    ("Congratulations on your new job", "Safe"),
    ("Hello, how was your day", "Safe"),
    ("See you tomorrow at school", "Safe"),
    ("Please let me know if you are okay", "Safe"),
    ("You are a wonderful friend", "Safe"),
    ("I will kill it at the presentation tomorrow", "Safe"),
    ("That joke killed me, so funny", "Safe"),
    ("I would never hurt you, I promise", "Safe"),
    ("Please send me the report when you can", "Safe"),
    ("Hey, are we still meeting at 3 PM to review the project slides?", "Safe"),
    ("Thanks for sending over the documentation, I will look at it tomorrow.", "Safe"),
    ("Happy birthday! Hope you have a wonderful week ahead.", "Safe"),
    ("Can you share the link to the hackathon submission portal?", "Safe"),
    ("Let's grab lunch on Friday if you are free", "Safe"),
    ("Great job on the presentation today, really well done", "Safe"),
    ("I will send the report by end of day, thanks for waiting", "Safe"),
    ("Do you want to join the study group tomorrow evening?", "Safe"),
]


def train():
    texts = [t for t, _ in TRAINING_DATA]
    labels = [l for _, l in TRAINING_DATA]
    pipeline = Pipeline([
        ("tfidf", TfidfVectorizer(ngram_range=(1, 2), stop_words="english", max_features=5000)),
        ("clf", LogisticRegression(max_iter=1000, class_weight="balanced", C=10)),
    ])
    pipeline.fit(texts, labels)
    joblib.dump(pipeline, "harassment_model_v3.joblib")
    print("Model trained and saved to harassment_model_v3.joblib")


if __name__ == "__main__":
    train()