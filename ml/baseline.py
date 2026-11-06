from sklearn.linear_model import LogisticRegression

def train_baseline(X, y):
    clf = LogisticRegression(max_iter=1000, class_weight="balanced")
    clf.fit(X, y)
    return clf