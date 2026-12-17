<h2 id="experiences">Experiences</h2>

<ul class="experience-timeline">
{% for item in site.data.experiences.main %}
  <li class="exp-item">
    <div class="exp-header">
      <span class="exp-org">
        {% if item.organization_url %}
        <a href="{{ item.organization_url }}" target="_blank" rel="noopener">{{ item.organization }}</a>
        {% else %}
        {{ item.organization }}
        {% endif %}
      </span>
      <span class="exp-period">{{ item.period }}</span>
    </div>
    <div class="exp-role">
      {{ item.role }}{% if item.team or item.location %} <span class="exp-sep">·</span> <span class="exp-team">{{ item.team }}{% if item.team and item.location %}, {% endif %}{{ item.location }}</span>{% endif %}
    </div>
    {% if item.summary %}
    <div class="exp-summary">{{ item.summary }}</div>
    {% endif %}
  </li>
{% endfor %}
</ul>
