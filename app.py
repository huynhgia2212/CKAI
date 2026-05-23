import streamlit as st
import pandas as pd
import joblib
import re

# ==========================================
# PHẦN 1: TẢI CÁC MÔ HÌNH AI
# ==========================================
# 1. Tải mô hình kiểm tra URL
try:
    url_model = joblib.load('phishing_model_v2.pkl')
except:
    st.error("🚨 Không tìm thấy file phishing_model_v2.pkl!")
    st.stop()

# 2. Tải mô hình kiểm tra Văn bản (Email/SMS)
try:
    spam_model = joblib.load('spam_model.pkl')
    tfidf_vectorizer = joblib.load('tfidf_vectorizer.pkl')
except:
    st.error("🚨 Không tìm thấy file spam_model.pkl hoặc tfidf_vectorizer.pkl!")
    st.stop()


# ==========================================
# PHẦN 2: CÁC HÀM XỬ LÝ URL (CŨ)
# ==========================================
whitelist_domains = ['google.com', 'youtube.com', 'facebook.com', 'github.com', 'microsoft.com', 'drive.google.com', 'vnexpress.net']
def is_whitelisted(url):
    for domain in whitelist_domains:
        if domain in url.lower(): return True
    return False

suspicious_words = ['login', 'verify', 'update', 'secure', 'bank', 'account', 'free', 'bonus', 'paypal', 'admin', 'service', 'recover']
shorteners = ['bit.ly', 'goo.gl', 'tinyurl.com', 't.co', 'ow.ly', 'is.gd', 'buff.ly', 'tiny.cc']

def get_url_length(url): return len(str(url))
def count_dots(url): return str(url).count('.')
def count_hyphens(url): return str(url).count('-')
def count_at(url): return str(url).count('@')
def count_slashes(url): return str(url).count('/')
def has_ip_address(url):
    match = re.search(r'(([01]?\d\d?|2[0-4]\d|25[0-5])\.([01]?\d\d?|2[0-4]\d|25[0-5])\.([01]?\d\d?|2[0-4]\d|25[0-5])\.([01]?\d\d?|2[0-4]\d|25[0-5])\/)', str(url))
    return 1 if match else 0
def has_suspicious_words(url): return 1 if any(word in str(url).lower() for word in suspicious_words) else 0
def is_shortened(url): return 1 if any(domain in str(url).lower() for domain in shorteners) else 0

def extract_features(url):
    return pd.DataFrame({
        'url_length': [get_url_length(url)], 'count_dots': [count_dots(url)],
        'count_hyphens': [count_hyphens(url)], 'count_at': [count_at(url)],
        'count_slashes': [count_slashes(url)], 'has_ip': [has_ip_address(url)],
        'has_suspicious_words': [has_suspicious_words(url)], 'is_shortened': [is_shortened(url)]
    })


# ==========================================
# PHẦN 3: GIAO DIỆN WEB (STREAMLIT)
# ==========================================
st.set_page_config(page_title="Hệ sinh thái An ninh mạng", page_icon="🛡️", layout="wide")
st.title("🛡️ Hệ Sinh Thái Nhận Diện Lừa Đảo Trực Tuyến")
st.markdown("**Đồ án môn Lập trình Trí tuệ Nhân tạo - Nhóm 3 người**")
st.markdown("---")

# Thêm tab mới cho Email/SMS
tab1, tab2, tab3 = st.tabs(["🔍 Kiểm tra Link (URL)", "📁 Quét File Link", "📧 Quét Văn bản (Email/SMS)"])

# --- TAB 1: URL ---
with tab1:
    st.markdown("### 🔍 Nhận diện đường link độc hại")
    url_input = st.text_input("Nhập đường link (URL) cần kiểm tra vào đây:", placeholder="Ví dụ: https://drive.google.com/...")
    
    if st.button("Kiểm tra Link", type="primary"):
        if url_input:
            if is_whitelisted(url_input):
                st.success("✅ **AN TOÀN:** Link này thuộc danh sách các tên miền uy tín hàng đầu!")
            else:
                features_df = extract_features(url_input)
                prediction = url_model.predict(features_df)[0]
                
                if prediction == 1:
                    st.error("🚨 **CẢNH BÁO: RẤT CÓ THỂ LÀ TRANG WEB LỪA ĐẢO (PHISHING)!**")
                else:
                    st.success("✅ **AN TOÀN:** AI đánh giá đường link này không có dấu hiệu nguy hiểm.")
        else:
            st.warning("Bạn chưa nhập đường link nào cả!")

# --- TAB 2: UPLOAD CSV ---
with tab2:
    st.markdown("### 📁 Kiểm tra hàng loạt đường link qua file CSV")
    uploaded_file = st.file_uploader("Chọn file CSV của bạn", type=['csv'])
    if uploaded_file is not None:
        test_df = pd.read_csv(uploaded_file)
        if 'URL' not in test_df.columns:
            st.error("🚨 File CSV của bạn bắt buộc phải có một cột tên là 'URL'!")
        else:
            st.info(f"Đã tải lên {len(test_df)} đường link. Đang nhờ AI xử lý...")
            batch_features = pd.DataFrame()
            batch_features['url_length'] = test_df['URL'].apply(get_url_length)
            batch_features['count_dots'] = test_df['URL'].apply(count_dots)
            batch_features['count_hyphens'] = test_df['URL'].apply(count_hyphens)
            batch_features['count_at'] = test_df['URL'].apply(count_at)
            batch_features['count_slashes'] = test_df['URL'].apply(count_slashes)
            batch_features['has_ip'] = test_df['URL'].apply(has_ip_address)
            batch_features['has_suspicious_words'] = test_df['URL'].apply(has_suspicious_words)
            batch_features['is_shortened'] = test_df['URL'].apply(is_shortened)
            
            predictions = url_model.predict(batch_features)
            test_df['Dự đoán AI'] = ["🚨 Lừa đảo" if p == 1 else "✅ An toàn" for p in predictions]
            st.success("🎉 Xử lý hoàn tất!")
            st.dataframe(test_df.head(50))

# --- TAB 3: EMAIL / SMS (TÍNH NĂNG MỚI) ---
with tab3:
    st.markdown("### 🕵️ Phân tích Nội dung Email & Tin nhắn (NLP)")
    st.markdown("Copy nội dung bức thư hoặc tin nhắn đáng ngờ dán vào ô dưới đây. AI sẽ dùng thuật toán Xử lý ngôn ngữ tự nhiên để truy tìm văn phong lừa đảo.")
    
    text_input = st.text_area("Nội dung Email / SMS:", height=200, placeholder="Ví dụ: Congratulations! You've won a $1000 Walmart gift card. Click here to claim...")
    
    if st.button("Quét Nội dung", type="primary"):
        if text_input:
            # 1. Dùng bộ từ điển TF-IDF dịch chữ thành số
            vectorized_text = tfidf_vectorizer.transform([text_input])
            
            # 2. Đưa vào mô hình dự đoán
            text_prediction = spam_model.predict(vectorized_text)[0]
            
            st.markdown("---")
            if text_prediction == 1:
                st.error("🚨 **CẢNH BÁO LỪA ĐẢO (SPAM):** AI phát hiện văn phong, từ ngữ trong đoạn text này rất giống với các mẫu dụ dỗ, lừa đảo hoặc chứa mã độc!")
            else:
                st.success("✅ **AN TOÀN (HAM):** Nội dung có vẻ là văn bản giao tiếp bình thường, an toàn.")
        else:
            st.warning("Bạn chưa dán nội dung nào vào!")